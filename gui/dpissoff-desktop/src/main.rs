#![forbid(unsafe_code)]

//! DPIssOff Desktop — rootless GTK4 + libadwaita launcher (`ADR-V2-010`).

mod cli_bridge;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;

use cli_bridge::{
    DesktopAppEntry, DoctorResponse, NewProfileRequest, ProfileSummary, SessionSummary,
};

const APP_ID: &str = "io.github.dpissoff.Desktop";

#[derive(Clone)]
struct AppState {
    apps_group: adw::PreferencesGroup,
    sessions_group: adw::PreferencesGroup,
    doctor_group: adw::PreferencesGroup,
    status_label: gtk4::Label,
    app_rows: Rc<RefCell<Vec<adw::ActionRow>>>,
    session_rows: Rc<RefCell<Vec<adw::ActionRow>>>,
    doctor_rows: Rc<RefCell<Vec<adw::ActionRow>>>,
    toast_overlay: adw::ToastOverlay,
}

impl AppState {
    fn toast(&self, message: &str) {
        let toast = adw::Toast::new(message);
        toast.set_timeout(3);
        self.toast_overlay.add_toast(toast);
    }

    fn clear_group(group: &adw::PreferencesGroup, rows: &Rc<RefCell<Vec<adw::ActionRow>>>) {
        for row in rows.borrow_mut().drain(..) {
            group.remove(&row);
        }
    }

    fn refresh(&self) {
        let state = self.clone();
        state.status_label.set_text("Refreshing…");
        glib::spawn_future_local(async move {
            let result = gio::spawn_blocking(|| {
                (
                    cli_bridge::list_profiles(),
                    cli_bridge::list_sessions(),
                    cli_bridge::run_doctor(),
                )
            })
            .await;
            match result {
                Ok((profiles, sessions, doctor)) => {
                    state.apply_refresh(profiles, sessions, doctor);
                }
                Err(_) => state.toast("Background refresh failed"),
            }
        });
    }

    fn apply_refresh(
        &self,
        profiles: Result<Vec<ProfileSummary>, String>,
        sessions: Result<Vec<SessionSummary>, String>,
        doctor: Result<DoctorResponse, String>,
    ) {
        Self::clear_group(&self.apps_group, &self.app_rows);
        Self::clear_group(&self.sessions_group, &self.session_rows);
        Self::clear_group(&self.doctor_group, &self.doctor_rows);

        let mut active_by_profile: HashMap<String, SessionSummary> = HashMap::new();
        match &sessions {
            Ok(list) => {
                if list.is_empty() {
                    let row = adw::ActionRow::builder()
                        .title("No active sessions")
                        .subtitle(
                            "Launch an application from the Apps tab to start a rootless session.",
                        )
                        .build();
                    self.sessions_group.add(&row);
                    self.session_rows.borrow_mut().push(row);
                } else {
                    for sess in list {
                        active_by_profile.insert(sess.profile_name.clone(), sess.clone());
                        let pid_info = sess
                            .dpissoff_pid
                            .map(|p| format!("PID {p}"))
                            .unwrap_or_else(|| "PID ?".to_owned());
                        let row = adw::ActionRow::builder()
                            .title(&sess.profile_name)
                            .subtitle(&format!(
                                "Session {} · {} · {}",
                                sess.session_id, sess.health, pid_info
                            ))
                            .build();
                        let stop_btn = gtk4::Button::builder()
                            .label("Stop")
                            .valign(gtk4::Align::Center)
                            .css_classes(["destructive-action"])
                            .build();
                        let target = sess.session_id.clone();
                        let state = self.clone();
                        stop_btn.connect_clicked(move |btn| {
                            btn.set_sensitive(false);
                            let state = state.clone();
                            let target = target.clone();
                            glib::spawn_future_local(async move {
                                let t_bg = target.clone();
                                let res =
                                    gio::spawn_blocking(move || cli_bridge::stop_target(&t_bg))
                                        .await;
                                match res {
                                    Ok(Ok(_)) => state.toast(&format!("Stopped session {target}")),
                                    Ok(Err(e)) => state.toast(&format!("Stop failed: {e}")),
                                    Err(_) => state.toast("Background stop task failed"),
                                }
                                state.refresh();
                            });
                        });
                        row.add_suffix(&stop_btn);
                        self.sessions_group.add(&row);
                        self.session_rows.borrow_mut().push(row);
                    }
                }
            }
            Err(err) => {
                let row = adw::ActionRow::builder()
                    .title("Unable to read sessions")
                    .subtitle(err)
                    .build();
                self.sessions_group.add(&row);
                self.session_rows.borrow_mut().push(row);
            }
        }

        match profiles {
            Ok(list) => {
                let active_count = list
                    .iter()
                    .filter(|p| {
                        active_by_profile
                            .get(&p.name)
                            .is_some_and(|s| s.health == "active")
                    })
                    .count();
                self.status_label.set_text(&format!(
                    "{} profiles · {} running",
                    list.len(),
                    active_count
                ));

                if list.is_empty() {
                    let row = adw::ActionRow::builder()
                        .title("No application profiles yet")
                        .subtitle("Click + Add App to configure your first application.")
                        .build();
                    self.apps_group.add(&row);
                    self.app_rows.borrow_mut().push(row);
                } else {
                    for profile in list {
                        let active = active_by_profile
                            .get(&profile.name)
                            .filter(|s| s.health == "active");
                        let kind = profile.kind.as_deref().unwrap_or("generic");
                        let subtitle = if let Some(sess) = active {
                            format!(
                                "Running · {} · {} ports · session {}",
                                kind,
                                profile.ports.len(),
                                sess.session_id
                            )
                        } else if !profile.valid {
                            format!(
                                "Invalid: {}",
                                profile.error.as_deref().unwrap_or("validation failed")
                            )
                        } else {
                            format!("Stopped · {} · {} ports", kind, profile.ports.len())
                        };

                        let row = adw::ActionRow::builder()
                            .title(&profile.name)
                            .subtitle(&subtitle)
                            .build();

                        let action_btn = if active.is_some() {
                            gtk4::Button::builder()
                                .label("Stop")
                                .valign(gtk4::Align::Center)
                                .css_classes(["destructive-action"])
                                .build()
                        } else {
                            gtk4::Button::builder()
                                .label("Start")
                                .valign(gtk4::Align::Center)
                                .sensitive(profile.valid)
                                .css_classes(["suggested-action"])
                                .build()
                        };

                        let name = profile.name.clone();
                        let is_running = active.is_some();
                        let state = self.clone();
                        action_btn.connect_clicked(move |btn| {
                            btn.set_sensitive(false);
                            let name = name.clone();
                            let state = state.clone();
                            glib::spawn_future_local(async move {
                                let n_bg = name.clone();
                                let res = gio::spawn_blocking(move || {
                                    if is_running {
                                        cli_bridge::stop_target(&n_bg)
                                    } else {
                                        cli_bridge::start_profile_detached(&n_bg)
                                    }
                                })
                                .await;
                                match res {
                                    Ok(Ok(_)) if is_running => {
                                        state.toast(&format!("Stopped {name}"));
                                    }
                                    Ok(Ok(_)) => {
                                        state.toast(&format!("Started {name}"));
                                    }
                                    Ok(Err(e)) => {
                                        state.toast(&format!("Action failed for {name}: {e}"));
                                    }
                                    Err(_) => state.toast("Background action failed"),
                                }
                                state.refresh();
                            });
                        });

                        let remove_btn = gtk4::Button::builder()
                            .icon_name("user-trash-symbolic")
                            .valign(gtk4::Align::Center)
                            .tooltip_text("Remove profile")
                            .css_classes(["flat"])
                            .sensitive(active.is_none())
                            .build();
                        let rm_name = profile.name.clone();
                        let rm_state = self.clone();
                        remove_btn.connect_clicked(move |btn| {
                            btn.set_sensitive(false);
                            let rm_name = rm_name.clone();
                            let rm_state = rm_state.clone();
                            glib::spawn_future_local(async move {
                                let n_bg = rm_name.clone();
                                let res =
                                    gio::spawn_blocking(move || cli_bridge::remove_profile(&n_bg))
                                        .await;
                                match res {
                                    Ok(Ok(())) => rm_state.toast(&format!("Removed {rm_name}")),
                                    Ok(Err(e)) => rm_state.toast(&format!("Remove failed: {e}")),
                                    Err(_) => rm_state.toast("Background remove failed"),
                                }
                                rm_state.refresh();
                            });
                        });

                        let icon_name = if active.is_some() {
                            "emblem-ok-symbolic"
                        } else if !profile.valid {
                            "dialog-warning-symbolic"
                        } else {
                            "application-x-executable-symbolic"
                        };
                        let icon = gtk4::Image::from_icon_name(icon_name);
                        row.add_prefix(&icon);
                        row.add_suffix(&action_btn);
                        row.add_suffix(&remove_btn);
                        self.apps_group.add(&row);
                        self.app_rows.borrow_mut().push(row);
                    }
                }
            }
            Err(err) => {
                self.status_label.set_text("CLI unavailable");
                let row = adw::ActionRow::builder()
                    .title("Unable to list profiles")
                    .subtitle(err)
                    .build();
                self.apps_group.add(&row);
                self.app_rows.borrow_mut().push(row);
            }
        }

        match doctor {
            Ok(report) => {
                let summary = if report.all_required_passed {
                    "Ready — all required rootless checks passed"
                } else {
                    "Attention — one or more required checks failed"
                };
                self.doctor_group.set_description(Some(summary));
                for check in report.checks {
                    let badge = match check.status.as_str() {
                        "pass" => "PASS",
                        "warn" => "WARN",
                        _ => "FAIL",
                    };
                    let req = if check.required {
                        "required"
                    } else {
                        "optional"
                    };
                    let row = adw::ActionRow::builder()
                        .title(&format!("[{badge}] {} ({req})", check.name))
                        .subtitle(&check.detail)
                        .build();
                    self.doctor_group.add(&row);
                    self.doctor_rows.borrow_mut().push(row);
                }
            }
            Err(err) => {
                let row = adw::ActionRow::builder()
                    .title("Unable to run doctor")
                    .subtitle(err)
                    .build();
                self.doctor_group.add(&row);
                self.doctor_rows.borrow_mut().push(row);
            }
        }
    }
}

fn show_add_app_dialog(parent: &adw::ApplicationWindow, state: &AppState) {
    let dialog = adw::Window::builder()
        .title("Add Application Profile")
        .transient_for(parent)
        .modal(true)
        .default_width(480)
        .default_height(460)
        .build();

    let header = adw::HeaderBar::new();
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let save_btn = gtk4::Button::builder()
        .label("Save")
        .css_classes(["suggested-action"])
        .build();
    header.pack_start(&cancel_btn);
    header.pack_end(&save_btn);

    let apps: Vec<DesktopAppEntry> = cli_bridge::scan_desktop_apps();
    let mut labels = vec!["— Select installed app (optional) —".to_owned()];
    for app in &apps {
        labels.push(format!("{} ({})", app.display_name, app.exec_path));
    }
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let app_model = gtk4::StringList::new(&label_refs);
    let picker = adw::ComboRow::builder()
        .title("Installed application")
        .model(&app_model)
        .build();

    let name_entry = adw::EntryRow::builder().title("Profile name").build();
    let exec_entry = adw::EntryRow::builder()
        .title("Executable path (e.g. /usr/bin/chromium)")
        .build();
    let kind_model = gtk4::StringList::new(&["chromium", "generic"]);
    let kind_row = adw::ComboRow::builder()
        .title("Application kind")
        .model(&kind_model)
        .build();
    let domains_entry = adw::EntryRow::builder()
        .title("Domains (comma-separated)")
        .text("example.com, *.example.com")
        .build();
    let ports_entry = adw::EntryRow::builder()
        .title("Ports (comma-separated)")
        .text("443")
        .build();
    let strategies_entry = adw::EntryRow::builder()
        .title("Strategies (comma-separated)")
        .text("tlsrec:sni, split:sni")
        .build();

    let apps_clone = apps.clone();
    let name_clone = name_entry.clone();
    let exec_clone = exec_entry.clone();
    picker.connect_selected_notify(move |combo| {
        let idx = combo.selected() as usize;
        if idx > 0 {
            if let Some(app) = apps_clone.get(idx - 1) {
                name_clone.set_text(&app.profile_slug);
                exec_clone.set_text(&app.exec_path);
            }
        }
    });

    let group = adw::PreferencesGroup::new();
    group.add(&picker);
    group.add(&name_entry);
    group.add(&exec_entry);
    group.add(&kind_row);
    group.add(&domains_entry);
    group.add(&ports_entry);
    group.add(&strategies_entry);

    let page = adw::PreferencesPage::new();
    page.add(&group);

    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    content.append(&header);
    content.append(&page);
    dialog.set_content(Some(&content));

    let dlg_cancel = dialog.clone();
    cancel_btn.connect_clicked(move |_| dlg_cancel.close());

    let dlg_save = dialog.clone();
    let state_save = state.clone();
    save_btn.connect_clicked(move |_| {
        let name = name_entry.text().to_string();
        let exec_path = exec_entry.text().to_string();
        let kind = if kind_row.selected() == 0 {
            "chromium"
        } else {
            "generic"
        }
        .to_owned();
        let domains: Vec<String> = domains_entry
            .text()
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let ports: Result<Vec<u16>, _> = ports_entry
            .text()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::parse::<u16>)
            .collect();
        let Ok(ports) = ports else {
            state_save.toast("Ports must be valid numbers (e.g. 443, 2053)");
            return;
        };
        let strategies: Vec<String> = strategies_entry
            .text()
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();

        let req = NewProfileRequest {
            name: name.clone(),
            exec_path,
            kind,
            domains,
            ports,
            strategies,
        };
        let state_inner = state_save.clone();
        let dlg_inner = dlg_save.clone();
        glib::spawn_future_local(async move {
            let res = gio::spawn_blocking(move || cli_bridge::create_profile(&req)).await;
            match res {
                Ok(Ok(())) => {
                    state_inner.toast(&format!("Created profile {name}"));
                    dlg_inner.close();
                    state_inner.refresh();
                }
                Ok(Err(e)) => {
                    state_inner.toast(&format!("Failed to create profile: {e}"));
                }
                Err(_) => state_inner.toast("Background create failed"),
            }
        });
    });

    dialog.present();
}

fn build_ui(app: &adw::Application) {
    let stack = adw::ViewStack::new();

    let apps_group = adw::PreferencesGroup::builder()
        .title("Applications")
        .description("Launch applications inside isolated rootless sessions.")
        .build();
    let apps_page = adw::PreferencesPage::new();
    apps_page.add(&apps_group);
    let apps_child = stack.add_titled(&apps_page, Some("apps"), "Apps");
    apps_child.set_icon_name(Some("application-x-executable-symbolic"));

    let sessions_group = adw::PreferencesGroup::builder()
        .title("Active Sessions")
        .description("Detached sessions survive closing this window.")
        .build();
    let sessions_page = adw::PreferencesPage::new();
    sessions_page.add(&sessions_group);
    let sessions_child = stack.add_titled(&sessions_page, Some("sessions"), "Sessions");
    sessions_child.set_icon_name(Some("utilities-system-monitor-symbolic"));

    let doctor_group = adw::PreferencesGroup::builder()
        .title("Environment Diagnostics")
        .description("Read-only rootless readiness checks.")
        .build();
    let doctor_page = adw::PreferencesPage::new();
    doctor_page.add(&doctor_group);
    let doctor_child = stack.add_titled(&doctor_page, Some("doctor"), "Doctor");
    doctor_child.set_icon_name(Some("emblem-system-symbolic"));

    let switcher = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();

    let add_btn = gtk4::Button::builder()
        .label("Add App")
        .icon_name("list-add-symbolic")
        .tooltip_text("Create a new application profile")
        .build();
    let refresh_btn = gtk4::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text("Refresh status")
        .build();

    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&switcher));
    header.pack_start(&add_btn);
    header.pack_end(&refresh_btn);

    let status_label = gtk4::Label::builder()
        .label("Loading…")
        .margin_top(6)
        .margin_bottom(6)
        .css_classes(["dim-label", "caption"])
        .build();

    let main_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    main_box.append(&header);
    main_box.append(&stack);
    main_box.append(&status_label);

    let toast_overlay = adw::ToastOverlay::new();
    toast_overlay.set_child(Some(&main_box));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("DPIssOff Desktop")
        .icon_name("io.github.dpissoff.Desktop")
        .default_width(680)
        .default_height(520)
        .content(&toast_overlay)
        .build();

    let state = AppState {
        apps_group,
        sessions_group,
        doctor_group,
        status_label,
        app_rows: Rc::new(RefCell::new(Vec::new())),
        session_rows: Rc::new(RefCell::new(Vec::new())),
        doctor_rows: Rc::new(RefCell::new(Vec::new())),
        toast_overlay,
    };

    let state_refresh = state.clone();
    refresh_btn.connect_clicked(move |_| state_refresh.refresh());

    let state_add = state.clone();
    let win_add = window.clone();
    add_btn.connect_clicked(move |_| show_add_app_dialog(&win_add, &state_add));

    state.refresh();
    let state_timer = state.clone();
    glib::timeout_add_seconds_local(5, move || {
        state_timer.refresh();
        glib::ControlFlow::Continue
    });
    window.present();
}

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run()
}
