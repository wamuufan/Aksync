//! Line icons with a size of 24 x 24, drawn in the color of the text around them.

use leptos::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Activity,
    ArrowRight,
    Check,
    ChevronRight,
    Clipboard,
    Cloud,
    Desktop,
    Document,
    Download,
    External,
    Folder,
    FolderAdd,
    Gear,
    History,
    Key,
    Lock,
    Music,
    Pause,
    Picture,
    Play,
    Reset,
    Save,
    Shield,
    Sync,
    Trash,
    Unlock,
    Upload,
    Video,
    Warning,
}

impl Icon {
    /// The icon of a synced folder, by the name that the daemon gives it
    pub fn of_folder(name: &str) -> Self {
        match name {
            "desktop" => Self::Desktop,
            "documents" => Self::Document,
            "downloads" => Self::Download,
            "music" => Self::Music,
            "pictures" => Self::Picture,
            "videos" => Self::Video,
            _ => Self::Folder,
        }
    }

    const fn paths(self) -> &'static [&'static str] {
        match self {
            Self::Activity => &["M22 12h-4l-3 9L9 3l-3 9H2"],
            Self::ArrowRight => &["M5 12h14", "m12 5 7 7-7 7"],
            Self::Check => &["M20 6 9 17l-5-5"],
            Self::ChevronRight => &["m9 18 6-6-6-6"],
            Self::Clipboard => &[
                "M9 2h6a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z",
                "M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2",
            ],
            Self::Cloud => &["M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"],
            Self::Desktop => &[
                "M4 3h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M8 21h8",
                "M12 17v4",
            ],
            Self::Document => &[
                "M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z",
                "M14 2v6h6",
                "M16 13H8",
                "M16 17H8",
                "M10 9H8",
            ],
            Self::Download => &[
                "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4",
                "M7 10l5 5 5-5",
                "M12 15V3",
            ],
            Self::External => &[
                "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6",
                "M15 3h6v6",
                "M10 14 21 3",
            ],
            Self::Folder => &[FOLDER],
            Self::FolderAdd => &[FOLDER, "M12 10v6", "M9 13h6"],
            Self::Gear => &[
                "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z",
                "M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0z",
            ],
            Self::History => &[
                "M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8",
                "M3 3v5h5",
                "M12 7v5l4 2",
            ],
            Self::Key => &[
                "m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4",
            ],
            Self::Lock => &[LOCK_BODY, "M7 11V7a5 5 0 0 1 10 0v4"],
            Self::Music => &[
                "M9 18V5l12-2v13",
                "M9 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0z",
                "M21 16a3 3 0 1 1-6 0 3 3 0 0 1 6 0z",
            ],
            Self::Pause => &["M8 5v14", "M16 5v14"],
            Self::Picture => &[
                "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M11 9a2 2 0 1 1-4 0 2 2 0 0 1 4 0z",
                "m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21",
            ],
            Self::Play => &["M6 3l14 9-14 9z"],
            Self::Reset => &["M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8", "M3 3v5h5"],
            Self::Save => &[
                "M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z",
                "M17 21v-8H7v8",
                "M7 3v5h8",
            ],
            Self::Shield => &["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"],
            Self::Sync => &[
                "M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8",
                "M3 3v5h5",
                "M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16",
                "M16 21h5v-5",
            ],
            Self::Trash => &[
                "M3 6h18",
                "M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6",
                "M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2",
            ],
            Self::Unlock => &[LOCK_BODY, "M7 11V7a5 5 0 0 1 9.9-1"],
            Self::Upload => &[
                "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4",
                "M17 8l-5-5-5 5",
                "M12 3v12",
            ],
            Self::Video => &[
                "M5 5h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z",
                "M10 9l5 3-5 3z",
            ],
            Self::Warning => &[
                "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z",
                "M12 9v4",
                "M12 17h.01",
            ],
        }
    }
}

const FOLDER: &str = "M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z";
const LOCK_BODY: &str = "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z";

impl IntoView for Icon {
    fn into_view(self) -> View {
        view! {
            <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
                {self.paths().iter().map(|path| view! { <path d=*path/> }).collect_view()}
            </svg>
        }
        .into_view()
    }
}
