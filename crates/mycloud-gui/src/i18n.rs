#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    Turkish,
}

#[allow(dead_code)]
impl Language {
    pub fn toggle(&self) -> Self {
        match self {
            Self::English => Self::Turkish,
            Self::Turkish => Self::English,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::English => "EN",
            Self::Turkish => "TR",
        }
    }

    pub fn brand_subtitle(&self) -> &'static str {
        match self {
            Self::English => "Files On-Demand",
            Self::Turkish => "İsteğe Bağlı Dosyalar",
        }
    }

    pub fn e2ee_badge(&self) -> &'static str {
        "E2EE Active"
    }

    pub fn sync_status_title(&self) -> &'static str {
        match self {
            Self::English => "Synchronization Status",
            Self::Turkish => "Eşitleme Durumu",
        }
    }

    pub fn state_setup_required(&self) -> &'static str {
        match self {
            Self::English => "Setup Required",
            Self::Turkish => "Kurulum Gerekli",
        }
    }

    pub fn state_connecting(&self) -> &'static str {
        match self {
            Self::English => "Connecting to cloud...",
            Self::Turkish => "Buluta bağlanıyor...",
        }
    }

    pub fn state_idle(&self) -> &'static str {
        match self {
            Self::English => "All files up to date",
            Self::Turkish => "Tüm dosyalar güncel",
        }
    }

    pub fn state_syncing(&self) -> &'static str {
        match self {
            Self::English => "Syncing in progress...",
            Self::Turkish => "Eşitleme devam ediyor...",
        }
    }

    pub fn state_paused(&self) -> &'static str {
        match self {
            Self::English => "Sync Paused",
            Self::Turkish => "Eşitleme Duraklatıldı",
        }
    }

    pub fn state_locked(&self) -> &'static str {
        match self {
            Self::English => "Vault Locked",
            Self::Turkish => "Kasa Kilitli",
        }
    }

    pub fn state_offline(&self) -> &'static str {
        match self {
            Self::English => "Daemon Offline",
            Self::Turkish => "Daemon Çevrimdışı",
        }
    }

    pub fn state_error(&self) -> &'static str {
        match self {
            Self::English => "Error",
            Self::Turkish => "Hata",
        }
    }

    pub fn vault_locked_title(&self) -> &'static str {
        match self {
            Self::English => "Unlock Encrypted Vault",
            Self::Turkish => "Şifreli Kasayı Aç",
        }
    }

    pub fn vault_locked_subtitle(&self) -> &'static str {
        match self {
            Self::English => {
                "Enter your master vault password to mount your zero-knowledge cloud drive."
            }
            Self::Turkish => "Sıfır-bilgi bulut sürücünüzü bağlamak için ana kasa şifrenizi girin.",
        }
    }

    pub fn unlock_btn(&self) -> &'static str {
        match self {
            Self::English => "Unlock Vault",
            Self::Turkish => "Kasayı Aç",
        }
    }

    pub fn unlocking_btn(&self) -> &'static str {
        match self {
            Self::English => "Unlocking & Mounting...",
            Self::Turkish => "Açılıyor ve Bağlanıyor...",
        }
    }

    pub fn unlock_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Enter Master Password...",
            Self::Turkish => "Ana Şifreyi Girin...",
        }
    }

    pub fn upload_speed(&self) -> &'static str {
        match self {
            Self::English => "Upload Speed",
            Self::Turkish => "Yükleme Hızı",
        }
    }

    pub fn download_speed(&self) -> &'static str {
        match self {
            Self::English => "Download Speed",
            Self::Turkish => "İndirme Hızı",
        }
    }

    pub fn storage_usage(&self) -> &'static str {
        match self {
            Self::English => "Cloud Storage",
            Self::Turkish => "Bulut Depolama",
        }
    }

    pub fn files_synced(&self) -> &'static str {
        match self {
            Self::English => "Monitored Files",
            Self::Turkish => "İzlenen Dosyalar",
        }
    }

    pub fn pause_btn(&self) -> &'static str {
        match self {
            Self::English => "Pause Sync",
            Self::Turkish => "Eşitlemeyi Duraklat",
        }
    }

    pub fn resume_btn(&self) -> &'static str {
        match self {
            Self::English => "Resume Sync",
            Self::Turkish => "Eşitlemeyi Sürdür",
        }
    }

    pub fn sync_now_btn(&self) -> &'static str {
        match self {
            Self::English => "Sync Now",
            Self::Turkish => "Şimdi Eşitle",
        }
    }

    pub fn open_folder_btn(&self) -> &'static str {
        match self {
            Self::English => "Open Folder",
            Self::Turkish => "Klasörü Aç",
        }
    }

    pub fn system_details(&self) -> &'static str {
        match self {
            Self::English => "Mount & Security Parameters",
            Self::Turkish => "Bağlantı ve Güvenlik Parametreleri",
        }
    }

    pub fn cipher(&self) -> &'static str {
        match self {
            Self::English => "Cipher Suite",
            Self::Turkish => "Şifreleme Algoritması",
        }
    }

    pub fn kdf(&self) -> &'static str {
        match self {
            Self::English => "Key Derivation",
            Self::Turkish => "Anahtar Türetme",
        }
    }

    pub fn mount_point(&self) -> &'static str {
        match self {
            Self::English => "Target FUSE Mount",
            Self::Turkish => "Hedef FUSE Bağlantı Noktası",
        }
    }

    pub fn cache_path(&self) -> &'static str {
        match self {
            Self::English => "Encrypted Cache",
            Self::Turkish => "Şifreli Önbellek",
        }
    }

    pub fn sync_folder(&self) -> &'static str {
        match self {
            Self::English => "Local Sync Folder",
            Self::Turkish => "Yerel Eşitleme Klasörü",
        }
    }

    pub fn connected_account(&self) -> &'static str {
        match self {
            Self::English => "Cloud Storage (Encrypted)",
            Self::Turkish => "Bulut Depolama (Şifrelenmiş)",
        }
    }

    pub fn open_btn_short(&self) -> &'static str {
        match self {
            Self::English => "Open",
            Self::Turkish => "Aç",
        }
    }

    pub fn nav_sync_folders(&self) -> &'static str {
        match self {
            Self::English => "Sync & Folders",
            Self::Turkish => "Eşitleme ve Klasörler",
        }
    }

    pub fn nav_activity(&self) -> &'static str {
        match self {
            Self::English => "Activity",
            Self::Turkish => "Etkinlik",
        }
    }

    pub fn nav_vault_security(&self) -> &'static str {
        match self {
            Self::English => "Vault Security",
            Self::Turkish => "Kasa Güvenliği",
        }
    }

    pub fn nav_app_settings(&self) -> &'static str {
        match self {
            Self::English => "Application Settings",
            Self::Turkish => "Uygulama Ayarları",
        }
    }

    pub fn synced_home_folders_title(&self) -> &'static str {
        match self {
            Self::English => "Synced Home Folders",
            Self::Turkish => "Eşitlenen Ev Klasörleri",
        }
    }

    pub fn synced_home_folders_subtitle(&self) -> &'static str {
        match self {
            Self::English => "Selected folders are automatically backed up to the encrypted vault",
            Self::Turkish => "Seçili klasörler şifreli kasaya otomatik yedeklenir",
        }
    }

    pub fn sync_hidden_checkbox_label(&self) -> &'static str {
        match self {
            Self::English => "Sync hidden files (starting with .)",
            Self::Turkish => "Gizli dosyaları (. ile başlayanlar) eşitle",
        }
    }

    pub fn storage_short_label(&self) -> &'static str {
        match self {
            Self::English => "Storage",
            Self::Turkish => "Depolama",
        }
    }

    pub fn pause_short_btn(&self) -> &'static str {
        match self {
            Self::English => "Pause",
            Self::Turkish => "Duraklat",
        }
    }

    pub fn resume_short_btn(&self) -> &'static str {
        match self {
            Self::English => "Resume",
            Self::Turkish => "Sürdür",
        }
    }

    pub fn sync_folders_title(&self) -> &'static str {
        match self {
            Self::English => "Home Folders Sync",
            Self::Turkish => "Home Klasör Eşitleme",
        }
    }

    pub fn sync_folders_desc(&self) -> &'static str {
        match self {
            Self::English => "Select user home folders to sync with cloud storage",
            Self::Turkish => "Bulut depolamaya eşitlenecek kullanıcı klasörlerini seçin",
        }
    }

    pub fn sync_folder_target_hint(&self) -> &'static str {
        match self {
            Self::English => "Target: Encrypted Vault /home/",
            Self::Turkish => "Hedef: Şifreli Kasa /home/",
        }
    }

    pub fn sync_folders_empty(&self) -> &'static str {
        match self {
            Self::English => "No folders detected in home directory",
            Self::Turkish => "Home dizininde klasör bulunamadı",
        }
    }

    // --- Setup Wizard Translations ---

    pub fn wizard_title(&self) -> &'static str {
        match self {
            Self::English => "Welcome to MyCloud",
            Self::Turkish => "MyCloud'a Hoş Geldiniz",
        }
    }

    pub fn wizard_subtitle(&self) -> &'static str {
        match self {
            Self::English => "First-Time Setup: Configure your cloud storage and encryption vault.",
            Self::Turkish => "İlk Kurulum: Bulut depolamanızı ve şifreleme kasanızı yapılandırın.",
        }
    }

    pub fn wizard_step1_badge(&self) -> &'static str {
        match self {
            Self::English => "Step 1: Cloud Storage",
            Self::Turkish => "1. Adım: Bulut Depolama",
        }
    }

    pub fn wizard_step1_desc(&self) -> &'static str {
        match self {
            Self::English => "Choose a cloud storage backend (Google Drive, OneDrive, Dropbox, S3, WebDAV, or an existing rclone remote).",
            Self::Turkish => "Bir bulut depolama sağlayıcısı seçin (Google Drive, OneDrive, Dropbox, S3, WebDAV veya mevcut rclone uzak konumu).",
        }
    }

    pub fn wizard_provider_label(&self) -> &'static str {
        match self {
            Self::English => "Cloud Storage Provider",
            Self::Turkish => "Bulut Depolama Sağlayıcısı",
        }
    }

    pub fn wizard_provider_s3(&self) -> &'static str {
        match self {
            Self::English => "S3 Compatible (AWS / R2 / B2 / MinIO)",
            Self::Turkish => "S3 Uyumlu (AWS / R2 / B2 / MinIO)",
        }
    }

    pub fn wizard_provider_webdav(&self) -> &'static str {
        match self {
            Self::English => "WebDAV / Nextcloud",
            Self::Turkish => "WebDAV / Nextcloud",
        }
    }

    pub fn wizard_provider_existing(&self) -> &'static str {
        match self {
            Self::English => "Existing rclone Remote",
            Self::Turkish => "Mevcut rclone Uzak Konumu",
        }
    }

    pub fn wizard_root_prefix_label(&self) -> &'static str {
        match self {
            Self::English => "Root Subfolder (Optional)",
            Self::Turkish => "Kök Alt Klasör (İsteğe Bağlı)",
        }
    }

    pub fn wizard_root_prefix_placeholder(&self) -> &'static str {
        match self {
            Self::English => "e.g. Backups/Work (leave empty for root)",
            Self::Turkish => "örn. Yedekler/Is (kök için boş bırakın)",
        }
    }

    pub fn wizard_authorize_browser_btn(&self) -> &'static str {
        match self {
            Self::English => "Authorize in Browser",
            Self::Turkish => "Tarayıcıda Yetkilendir",
        }
    }

    pub fn wizard_authorizing_btn(&self) -> &'static str {
        match self {
            Self::English => "Authorizing via Browser...",
            Self::Turkish => "Tarayıcı ile Yetkilendiriliyor...",
        }
    }

    pub fn wizard_verifying_btn(&self) -> &'static str {
        match self {
            Self::English => "Verifying Connection...",
            Self::Turkish => "Bağlantı Doğrulanıyor...",
        }
    }

    pub fn wizard_s3_provider_label(&self) -> &'static str {
        match self {
            Self::English => "S3 Provider Preset",
            Self::Turkish => "S3 Sağlayıcı Ön Ayarı",
        }
    }

    pub fn wizard_s3_bucket_label(&self) -> &'static str {
        match self {
            Self::English => "Bucket Name (Required)",
            Self::Turkish => "Bucket (Kova) Adı (Zorunlu)",
        }
    }

    pub fn wizard_s3_bucket_placeholder(&self) -> &'static str {
        "my-aksync-bucket"
    }

    pub fn wizard_s3_endpoint_label(&self) -> &'static str {
        match self {
            Self::English => "Endpoint URL",
            Self::Turkish => "Uç Nokta (Endpoint) URL",
        }
    }

    pub fn wizard_s3_endpoint_placeholder(&self) -> &'static str {
        match self {
            Self::English => "https://account.r2.cloudflarestorage.com (optional for AWS)",
            Self::Turkish => "https://account.r2.cloudflarestorage.com (AWS için isteğe bağlı)",
        }
    }

    pub fn wizard_s3_region_label(&self) -> &'static str {
        match self {
            Self::English => "Region",
            Self::Turkish => "Bölge (Region)",
        }
    }

    pub fn wizard_s3_region_placeholder(&self) -> &'static str {
        match self {
            Self::English => "us-east-1 or auto",
            Self::Turkish => "us-east-1 veya auto",
        }
    }

    pub fn wizard_s3_access_key_label(&self) -> &'static str {
        match self {
            Self::English => "Access Key ID",
            Self::Turkish => "Access Key ID (Erişim Anahtarı)",
        }
    }

    pub fn wizard_s3_secret_key_label(&self) -> &'static str {
        match self {
            Self::English => "Secret Access Key",
            Self::Turkish => "Secret Access Key (Gizli Anahtar)",
        }
    }

    pub fn wizard_s3_connect_btn(&self) -> &'static str {
        match self {
            Self::English => "Verify & Connect S3",
            Self::Turkish => "Doğrula ve S3'e Bağlan",
        }
    }

    pub fn wizard_webdav_url_label(&self) -> &'static str {
        match self {
            Self::English => "Server WebDAV URL",
            Self::Turkish => "WebDAV Sunucu URL'si",
        }
    }

    pub fn wizard_webdav_url_placeholder(&self) -> &'static str {
        "https://cloud.example.com/remote.php/dav/files/user/"
    }

    pub fn wizard_webdav_vendor_label(&self) -> &'static str {
        match self {
            Self::English => "Server Type",
            Self::Turkish => "Sunucu Türü",
        }
    }

    pub fn wizard_webdav_user_label(&self) -> &'static str {
        match self {
            Self::English => "Username",
            Self::Turkish => "Kullanıcı Adı",
        }
    }

    pub fn wizard_webdav_password_label(&self) -> &'static str {
        match self {
            Self::English => "Password / App Password",
            Self::Turkish => "Şifre / Uygulama Şifresi",
        }
    }

    pub fn wizard_webdav_connect_btn(&self) -> &'static str {
        match self {
            Self::English => "Verify & Connect WebDAV",
            Self::Turkish => "Doğrula ve WebDAV'a Bağlan",
        }
    }

    pub fn wizard_existing_remote_label(&self) -> &'static str {
        match self {
            Self::English => "Select rclone Remote",
            Self::Turkish => "rclone Uzak Konumu Seçin",
        }
    }

    pub fn wizard_existing_refresh_btn(&self) -> &'static str {
        match self {
            Self::English => "Refresh Remotes",
            Self::Turkish => "Listeyi Yenile",
        }
    }

    pub fn wizard_existing_empty(&self) -> &'static str {
        match self {
            Self::English => "No remotes found in rclone.conf",
            Self::Turkish => "rclone.conf içinde uzak konum bulunamadı",
        }
    }

    pub fn wizard_existing_connect_btn(&self) -> &'static str {
        match self {
            Self::English => "Verify & Use Remote",
            Self::Turkish => "Doğrula ve Uzak Konumu Kullan",
        }
    }

    pub fn wizard_change_provider_btn(&self) -> &'static str {
        match self {
            Self::English => "Change Provider",
            Self::Turkish => "Sağlayıcıyı Değiştir",
        }
    }

    pub fn wizard_provider_connected_msg(&self, provider_name: &str) -> String {
        match self {
            Self::English => format!("{provider_name} connected successfully!"),
            Self::Turkish => format!("{provider_name} bağlantısı başarıyla kuruldu!"),
        }
    }

    pub fn wizard_connect_gdrive(&self) -> &'static str {
        match self {
            Self::English => "Connect Google Drive",
            Self::Turkish => "Google Drive'a Bağlan",
        }
    }

    pub fn wizard_connecting(&self) -> &'static str {
        match self {
            Self::English => "Authorizing via Browser...",
            Self::Turkish => "Tarayıcı ile Yetkilendiriliyor...",
        }
    }

    pub fn wizard_step1_success(&self) -> &'static str {
        match self {
            Self::English => "Google Drive connected successfully!",
            Self::Turkish => "Google Drive başarıyla bağlandı!",
        }
    }

    pub fn wizard_step2_badge(&self) -> &'static str {
        match self {
            Self::English => "Step 2: Cryptographic Vault",
            Self::Turkish => "2. Adım: Kriptografik Kasa",
        }
    }

    pub fn wizard_step2_desc(&self) -> &'static str {
        match self {
            Self::English => "Set your Master Password. It derives an Argon2id key to encrypt all files before uploading.",
            Self::Turkish => "Ana Şifrenizi belirleyin. Yükleme öncesinde tüm dosyaları şifrelemek için Argon2id anahtarı türetilir.",
        }
    }

    pub fn wizard_password_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Enter Master Password (min 8 chars)",
            Self::Turkish => "Ana Şifrenizi Girin (en az 8 karakter)",
        }
    }

    pub fn wizard_confirm_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Confirm Master Password",
            Self::Turkish => "Ana Şifreyi Doğrulayın",
        }
    }

    pub fn wizard_init_vault(&self) -> &'static str {
        match self {
            Self::English => "Initialize Vault & Launch",
            Self::Turkish => "Kasayı Başlat ve Aç",
        }
    }

    pub fn wizard_initializing(&self) -> &'static str {
        match self {
            Self::English => "Deriving Argon2id Key...",
            Self::Turkish => "Argon2id Anahtarı Türetiliyor...",
        }
    }

    pub fn wizard_pw_mismatch(&self) -> &'static str {
        match self {
            Self::English => "Passwords do not match!",
            Self::Turkish => "Şifreler uyuşmuyor!",
        }
    }

    pub fn wizard_pw_short(&self) -> &'static str {
        match self {
            Self::English => "Password must be at least 8 characters.",
            Self::Turkish => "Şifre en az 8 karakter olmalıdır.",
        }
    }

    pub fn settings_btn(&self) -> &'static str {
        match self {
            Self::English => "Settings",
            Self::Turkish => "Ayarlar",
        }
    }

    pub fn settings_title(&self) -> &'static str {
        match self {
            Self::English => "Preferences",
            Self::Turkish => "Ayarlar",
        }
    }

    pub fn settings_appearance_section(&self) -> &'static str {
        match self {
            Self::English => "Appearance",
            Self::Turkish => "Görünüm",
        }
    }

    pub fn settings_appearance_desc(&self) -> &'static str {
        match self {
            Self::English => "Interface language, desktop environment theme, and color preferences",
            Self::Turkish => "Arayüz dili, masaüstü ortamı teması ve renk tercihleri",
        }
    }

    pub fn settings_language_desc(&self) -> &'static str {
        match self {
            Self::English => "Application interface language (Türkçe / English)",
            Self::Turkish => "Uygulama arayüz dili (Türkçe / English)",
        }
    }

    pub fn settings_theme_mode(&self) -> &'static str {
        match self {
            Self::English => "Theme Style",
            Self::Turkish => "Tema Modu",
        }
    }

    pub fn settings_theme_mode_desc(&self) -> &'static str {
        match self {
            Self::English => "Synchronize with system theme or force light/dark mode",
            Self::Turkish => "Sistem temasıyla senkronize veya zorunlu açık/koyu mod",
        }
    }

    pub fn settings_ui_scale(&self) -> &'static str {
        match self {
            Self::English => "Interface Scale",
            Self::Turkish => "Arayüz Ölçeği",
        }
    }

    pub fn settings_ui_scale_desc(&self) -> &'static str {
        match self {
            Self::English => "Adjust text and widget sizing (Ctrl + / Ctrl - / Ctrl 0)",
            Self::Turkish => "Metin ve bileşen boyutlandırması (Ctrl + / Ctrl - / Ctrl 0)",
        }
    }

    pub fn theme_system(&self) -> &'static str {
        match self {
            Self::English => "System (Auto)",
            Self::Turkish => "Sistem (Otomatik)",
        }
    }

    pub fn theme_light(&self) -> &'static str {
        match self {
            Self::English => "Light",
            Self::Turkish => "Açık",
        }
    }

    pub fn theme_dark(&self) -> &'static str {
        match self {
            Self::English => "Dark",
            Self::Turkish => "Koyu",
        }
    }

    pub fn settings_accent_color(&self) -> &'static str {
        match self {
            Self::English => "Accent Color",
            Self::Turkish => "Vurgu Rengi",
        }
    }

    pub fn accent_system_dynamic(&self) -> &'static str {
        match self {
            Self::English => "System Dynamic (GNOME / Plasma)",
            Self::Turkish => "Sistem Dinamik (GNOME / Plasma)",
        }
    }

    pub fn settings_desktop_env(&self) -> &'static str {
        match self {
            Self::English => "Detected Desktop",
            Self::Turkish => "Algılanan Masaüstü",
        }
    }

    pub fn settings_fallback_badge(&self) -> &'static str {
        match self {
            Self::English => "Standard Adwaita Fallback",
            Self::Turkish => "Standart Adwaita Güvenli Mod",
        }
    }

    pub fn settings_advanced_theme(&self) -> &'static str {
        match self {
            Self::English => "Advanced Theme",
            Self::Turkish => "Gelişmiş Tema",
        }
    }

    pub fn settings_custom_theme_desc(&self) -> &'static str {
        match self {
            Self::English => "Override system colors manually",
            Self::Turkish => "Sistem renklerini el ile özelleştirin",
        }
    }

    pub fn settings_custom_enable(&self) -> &'static str {
        match self {
            Self::English => "Custom Colors",
            Self::Turkish => "Özel Renkler",
        }
    }

    pub fn settings_custom_window_bg(&self) -> &'static str {
        match self {
            Self::English => "Window Background",
            Self::Turkish => "Pencere Arka Planı",
        }
    }

    pub fn settings_custom_card_bg(&self) -> &'static str {
        match self {
            Self::English => "Card / Panel Color",
            Self::Turkish => "Kart ve Panel Rengi",
        }
    }

    pub fn settings_custom_accent(&self) -> &'static str {
        match self {
            Self::English => "Accent Color",
            Self::Turkish => "Vurgu Rengi",
        }
    }

    pub fn settings_custom_text(&self) -> &'static str {
        match self {
            Self::English => "Text Color",
            Self::Turkish => "Metin Rengi",
        }
    }

    pub fn settings_custom_reset(&self) -> &'static str {
        match self {
            Self::English => "Reset to System Colors",
            Self::Turkish => "Sistem Renklerine Sıfırla",
        }
    }

    pub fn settings_general_section(&self) -> &'static str {
        match self {
            Self::English => "General Settings",
            Self::Turkish => "Genel Ayarlar",
        }
    }

    pub fn settings_language(&self) -> &'static str {
        match self {
            Self::English => "Interface Language",
            Self::Turkish => "Arayüz Dili",
        }
    }

    pub fn settings_startup_launch(&self) -> &'static str {
        match self {
            Self::English => "Start minimized at login",
            Self::Turkish => "Girişte simge durumunda başlat",
        }
    }

    pub fn settings_sync_hidden_files(&self) -> &'static str {
        match self {
            Self::English => "Sync Hidden Files",
            Self::Turkish => "Gizli Dosyaları Eşitle",
        }
    }

    pub fn settings_sync_hidden_files_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Upload files and directories starting with a dot (e.g. .directory, .git)"
            }
            Self::Turkish => {
                "Nokta ile başlayan gizli dosya ve klasörleri (.directory vb.) kasaya yükle"
            }
        }
    }

    pub fn settings_advanced_section(&self) -> &'static str {
        match self {
            Self::English => "Advanced",
            Self::Turkish => "Gelişmiş",
        }
    }

    pub fn settings_advanced_desc(&self) -> &'static str {
        match self {
            Self::English => "Custom Google Drive API & Developer Settings",
            Self::Turkish => "Özel Google Drive API ve Geliştirici Ayarları",
        }
    }

    pub fn settings_custom_api_title(&self) -> &'static str {
        match self {
            Self::English => "Custom Google Drive API",
            Self::Turkish => "Özel Google Drive API",
        }
    }

    pub fn settings_custom_api_desc(&self) -> &'static str {
        match self {
            Self::English => "To avoid Google Drive's shared rate limits (Error 403: Rate Limit Exceeded), enter your own OAuth Client ID & Secret from Google Cloud Console.",
            Self::Turkish => "Google Drive'ın genel paylaşılan kota sınırlarını (Hata 403: Rate Limit Exceeded) aşmak için Google Cloud Console'dan aldığınız kendi OAuth Client ID ve Secret bilgilerinizi girin.",
        }
    }

    pub fn settings_client_id_label(&self) -> &'static str {
        match self {
            Self::English => "Client ID",
            Self::Turkish => "Client ID (İstemci Kimliği)",
        }
    }

    pub fn settings_client_secret_label(&self) -> &'static str {
        match self {
            Self::English => "Client Secret",
            Self::Turkish => "Client Secret (Gizli Anahtar)",
        }
    }

    pub fn settings_api_save_btn(&self) -> &'static str {
        match self {
            Self::English => "Save",
            Self::Turkish => "Kaydet",
        }
    }

    pub fn settings_api_saved_msg(&self) -> &'static str {
        match self {
            Self::English => "API credentials saved successfully.",
            Self::Turkish => "API kimlikleri başarıyla kaydedildi.",
        }
    }

    pub fn settings_api_auth_btn(&self) -> &'static str {
        match self {
            Self::English => "Authorize with Google",
            Self::Turkish => "Google ile Yetkilendir",
        }
    }

    pub fn settings_api_authorizing_msg(&self) -> &'static str {
        match self {
            Self::English => "Opening browser for authorization...",
            Self::Turkish => "Yetkilendirme için tarayıcı açılıyor...",
        }
    }

    pub fn settings_api_auth_success_msg(&self) -> &'static str {
        match self {
            Self::English => "Google Drive authorized successfully!",
            Self::Turkish => "Google Drive yetkilendirmesi başarıyla tamamlandı!",
        }
    }

    pub fn settings_api_save_and_auth_btn(&self) -> &'static str {
        match self {
            Self::English => "Save & Authorize with Google",
            Self::Turkish => "Kaydet ve Google ile Yetkilendir",
        }
    }

    pub fn settings_api_reauth_hint(&self) -> &'static str {
        match self {
            Self::English => "Note: Changing Client ID or Secret requires re-authorizing with Google so your OAuth token matches the new API credentials.",
            Self::Turkish => "Not: Özel API (Client ID / Secret) değiştirdiğinizde, OAuth anahtarının yeni API ile eşleşmesi için Google ile yeniden yetkilendirme yapılır.",
        }
    }

    pub fn settings_close_btn(&self) -> &'static str {
        match self {
            Self::English => "Done",
            Self::Turkish => "Tamam",
        }
    }

    pub fn wizard_recovery_title(&self) -> &'static str {
        match self {
            Self::English => "Save Your Recovery Key",
            Self::Turkish => "Kurtarma Anahtarınızı Kaydedin",
        }
    }

    pub fn wizard_next_step_btn(&self) -> &'static str {
        match self {
            Self::English => "Next Step",
            Self::Turkish => "Sonraki Adım",
        }
    }

    pub fn wizard_connecting_drive(&self) -> &'static str {
        match self {
            Self::English => "Connecting to Drive...",
            Self::Turkish => "Drive'a bağlanılıyor...",
        }
    }

    pub fn wizard_scanning_vaults(&self) -> &'static str {
        match self {
            Self::English => "Scanning vaults in cloud storage...",
            Self::Turkish => "Bulut depolamadaki kasalar taranıyor...",
        }
    }

    pub fn wizard_existing_vault_title(&self) -> &'static str {
        match self {
            Self::English => "Existing Vault Detected",
            Self::Turkish => "Mevcut Kasa Tespit Edildi",
        }
    }

    pub fn wizard_existing_vault_desc(&self) -> &'static str {
        match self {
            Self::English => "An existing vault was found in your cloud. Enter its recovery key to link:",
            Self::Turkish => "Bulutta daha önceden oluşturulmuş kasanız bulundu. Bağlamak için kurtarma anahtarınızı girin:",
        }
    }

    pub fn wizard_verify_key_btn(&self) -> &'static str {
        match self {
            Self::English => "Verify Recovery Key",
            Self::Turkish => "Kurtarma Anahtarını Doğrula",
        }
    }

    pub fn wizard_key_verified_msg(&self) -> &'static str {
        match self {
            Self::English => "Recovery key verified! Now set a new password for this vault:",
            Self::Turkish => {
                "Kurtarma anahtarı doğrulandı! Şimdi bu kasa için yeni parolanızı belirleyin:"
            }
        }
    }

    pub fn wizard_link_vault_btn(&self) -> &'static str {
        match self {
            Self::English => "Link & Unlock Vault",
            Self::Turkish => "Kasayı Bağla ve Aç",
        }
    }

    pub fn wizard_create_new_expander(&self) -> &'static str {
        match self {
            Self::English => "Create a New Vault",
            Self::Turkish => "Yeni Kasa Oluştur",
        }
    }

    pub fn wizard_vault_name_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Vault Name (e.g. Personal)",
            Self::Turkish => "Kasa Adı (örn. Kisisel)",
        }
    }

    pub fn wizard_vault_name_empty(&self) -> &'static str {
        match self {
            Self::English => "Please enter a vault name.",
            Self::Turkish => "Lütfen bir kasa adı girin.",
        }
    }

    pub fn wizard_step3_badge(&self) -> &'static str {
        match self {
            Self::English => "Step 3: Backup Recovery Key",
            Self::Turkish => "3. Adım: Kurtarma Anahtarını Yedekle",
        }
    }

    pub fn wizard_recovery_desc(&self) -> &'static str {
        match self {
            Self::English => "This 52-character key is the ONLY way to recover your vault if you forget your master password. Store it safely:",
            Self::Turkish => "Ana şifrenizi unutursanız kasanızı kurtarmak için tek yol bu 52 karakterlik anahtardır. Güvenli bir yere kaydedin:",
        }
    }

    pub fn wizard_recovery_confirm_btn(&self) -> &'static str {
        match self {
            Self::English => "I'm Ready",
            Self::Turkish => "Hazırım",
        }
    }

    pub fn wizard_recovery_countdown_btn(&self, secs: u8) -> String {
        match self {
            Self::English => format!("Please save your key! ({})", secs),
            Self::Turkish => format!("Anahtarınızı lütfen kaydedin! ({})", secs),
        }
    }

    pub fn wizard_copy_key_btn(&self) -> &'static str {
        match self {
            Self::English => "Copy Recovery Key",
            Self::Turkish => "Anahtarı Kopyala",
        }
    }

    pub fn wizard_key_copied_btn(&self) -> &'static str {
        match self {
            Self::English => "Copied to Clipboard!",
            Self::Turkish => "Panoya Kopyalandı!",
        }
    }

    pub fn wizard_advanced_api_expander(&self) -> &'static str {
        match self {
            Self::English => "Advanced (Custom OAuth Credentials)",
            Self::Turkish => "Gelişmiş (Özel OAuth Kimlikleri)",
        }
    }

    pub fn settings_cloud_provider_title(&self) -> &'static str {
        match self {
            Self::English => "Cloud Storage Provider",
            Self::Turkish => "Bulut Depolama Sağlayıcısı",
        }
    }

    pub fn settings_cloud_provider_desc(&self) -> &'static str {
        match self {
            Self::English => "View your active cloud backend, update OAuth/API credentials, or switch to another rclone provider.",
            Self::Turkish => "Etkin bulut arka ucunuzu görüntüleyin, kimlik bilgilerini güncelleyin veya başka bir rclone sağlayıcısına geçin.",
        }
    }

    pub fn settings_active_provider_label(&self) -> &'static str {
        match self {
            Self::English => "Active Backend",
            Self::Turkish => "Etkin Sağlayıcı",
        }
    }

    pub fn settings_active_remote_label(&self) -> &'static str {
        match self {
            Self::English => "Remote / Prefix",
            Self::Turkish => "Uzak Konum / Ön Ek",
        }
    }

    pub fn settings_switch_provider_warning(&self) -> &'static str {
        match self {
            Self::English => "Warning: Switching to a different cloud remote while a vault is configured will lock and unmount your active vault, and requires the same encrypted vault to exist on the new remote.",
            Self::Turkish => "Uyarı: Yapılandırılmış bir kasa varken farklı bir bulut uzak konumuna geçmek etkin kasanızı kilitler ve bağlantısını keser; yeni uzak konumda aynı şifreli kasanın bulunmasını gerektirir.",
        }
    }

    pub fn settings_provider_save_btn(&self) -> &'static str {
        match self {
            Self::English => "Save & Connect Provider",
            Self::Turkish => "Kaydet ve Sağlayıcıya Bağlan",
        }
    }

    pub fn settings_provider_saved_msg(&self) -> &'static str {
        match self {
            Self::English => "Cloud storage provider configured successfully.",
            Self::Turkish => "Bulut depolama sağlayıcısı başarıyla yapılandırıldı.",
        }
    }

    pub fn settings_provider_switched_locked_msg(&self) -> &'static str {
        match self {
            Self::English => "Cloud provider switched and vault locked. Unlock your vault to mount the new remote.",
            Self::Turkish => "Bulut sağlayıcısı değiştirildi ve kasa kilitlendi. Yeni uzak konumu bağlamak için kasanızı açın.",
        }
    }

    pub fn lock_vault_btn(&self) -> &'static str {
        match self {
            Self::English => "Lock Vault",
            Self::Turkish => "Kasayı Kilitle",
        }
    }

    pub fn forgot_password_link(&self) -> &'static str {
        match self {
            Self::English => "Forgot Password? (Use Recovery Key)",
            Self::Turkish => "Şifremi Unuttum (Kurtarma Anahtarı Kullan)",
        }
    }

    pub fn back_to_unlock_link(&self) -> &'static str {
        match self {
            Self::English => "Back to Password Unlock",
            Self::Turkish => "Şifre ile Açmaya Dön",
        }
    }

    pub fn recovery_key_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Enter 52-Character Recovery Key...",
            Self::Turkish => "52 Karakterlik Kurtarma Anahtarını Girin...",
        }
    }

    pub fn new_password_placeholder(&self) -> &'static str {
        match self {
            Self::English => "New Master Password (min 8 chars)",
            Self::Turkish => "Yeni Ana Şifre (en az 8 karakter)",
        }
    }

    pub fn recover_vault_btn(&self) -> &'static str {
        match self {
            Self::English => "Recover Vault & Update Password",
            Self::Turkish => "Kasayı Kurtar ve Şifreyi Güncelle",
        }
    }

    pub fn settings_security_section(&self) -> &'static str {
        match self {
            Self::English => "Security & Vault",
            Self::Turkish => "Güvenlik ve Kasa",
        }
    }

    pub fn settings_change_pw_title(&self) -> &'static str {
        match self {
            Self::English => "Change Master Vault Password",
            Self::Turkish => "Ana Kasa Şifresini Değiştir",
        }
    }

    pub fn settings_change_pw_desc(&self) -> &'static str {
        match self {
            Self::English => "Instant 0.01s update via envelope encryption (DEK/KEK) without re-encrypting files.",
            Self::Turkish => "Zarf şifreleme (DEK/KEK) sayesinde dosyalar yeniden şifrelenmeden 0.01 saniyede değiştirilir.",
        }
    }

    pub fn settings_current_pw_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Current Master Password",
            Self::Turkish => "Mevcut Ana Şifre",
        }
    }

    pub fn settings_new_pw_placeholder(&self) -> &'static str {
        match self {
            Self::English => "New Master Password (min 8 chars)",
            Self::Turkish => "Yeni Ana Şifre (en az 8 karakter)",
        }
    }

    pub fn settings_change_pw_btn(&self) -> &'static str {
        match self {
            Self::English => "Change Password",
            Self::Turkish => "Şifreyi Değiştir",
        }
    }

    pub fn change_pw_header_btn(&self) -> &'static str {
        match self {
            Self::English => "Change Password",
            Self::Turkish => "Şifre Değiştir",
        }
    }

    pub fn confirm_new_password_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Confirm New Password",
            Self::Turkish => "Yeni Şifreyi Doğrulayın",
        }
    }

    pub fn settings_pw_changed_msg(&self) -> &'static str {
        match self {
            Self::English => "Master password updated successfully!",
            Self::Turkish => "Ana şifre başarıyla güncellendi!",
        }
    }

    // --- Trash & Deletion Protection Translations ---

    pub fn settings_trash_protection_section(&self) -> &'static str {
        match self {
            Self::English => "Trash & Deletion Protection",
            Self::Turkish => "Çöp Kutusu ve Silme Koruması",
        }
    }

    pub fn settings_trash_protection_desc(&self) -> &'static str {
        match self {
            Self::English => "Automatic Trash cleanup rules and mass-deletion safety guard",
            Self::Turkish => {
                "Otomatik Çöp Kutusu temizleme kuralları ve toplu silme güvenlik sınırı"
            }
        }
    }

    pub fn settings_trash_retention_label(&self) -> &'static str {
        match self {
            Self::English => "Trash Retention (Days)",
            Self::Turkish => "Çöp Kutusu Saklama Süresi (Gün)",
        }
    }

    pub fn settings_trash_retention_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Permanently delete trashed files older than this many days (0 = Keep forever)"
            }
            Self::Turkish => {
                "Bu süreden eski çöp dosyalarını kalıcı olarak sil (0 = Süresiz sakla)"
            }
        }
    }

    pub fn settings_trash_max_size_label(&self) -> &'static str {
        match self {
            Self::English => "Max Trash Size (MiB)",
            Self::Turkish => "Azami Çöp Kutusu Boyutu (MiB)",
        }
    }

    pub fn settings_trash_max_size_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Prune oldest trashed files when Trash exceeds this size (0 = Unlimited)"
            }
            Self::Turkish => {
                "Çöp Kutusu bu boyutu aştığında en eski dosyaları temizle (0 = Sınırsız)"
            }
        }
    }

    pub fn settings_max_delete_label(&self) -> &'static str {
        match self {
            Self::English => "Max Batch Delete Limit",
            Self::Turkish => "Toplu Silme Güvenlik Sınırı",
        }
    }

    pub fn settings_max_delete_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Abort folder sync if a cycle plans to delete more than this many files (0 = Unlimited)"
            }
            Self::Turkish => {
                "Tek döngüde bu sayıdan fazla dosya silinecekse eşitlemeyi durdur (0 = Sınırsız)"
            }
        }
    }

    pub fn settings_trash_usage_label(&self) -> &'static str {
        match self {
            Self::English => "Current Trash Usage",
            Self::Turkish => "Mevcut Çöp Kutusu Kullanımı",
        }
    }

    pub fn settings_trash_usage_summary(&self, file_count: u64, size_str: &str) -> String {
        match self {
            Self::English => format!("{} file(s) ({})", file_count, size_str),
            Self::Turkish => format!("{} dosya ({})", file_count, size_str),
        }
    }

    pub fn settings_trash_refresh_btn(&self) -> &'static str {
        match self {
            Self::English => "Refresh",
            Self::Turkish => "Yenile",
        }
    }

    pub fn settings_empty_trash_btn(&self) -> &'static str {
        match self {
            Self::English => "Empty Trash",
            Self::Turkish => "Çöp Kutusunu Boşalt",
        }
    }

    pub fn settings_emptying_trash_btn(&self) -> &'static str {
        match self {
            Self::English => "Emptying...",
            Self::Turkish => "Boşaltılıyor...",
        }
    }

    pub fn settings_save_rules_btn(&self) -> &'static str {
        match self {
            Self::English => "Save Rules",
            Self::Turkish => "Kuralları Kaydet",
        }
    }

    pub fn settings_safety_saved_msg(&self) -> &'static str {
        match self {
            Self::English => "Trash & deletion protection rules saved.",
            Self::Turkish => "Çöp kutusu ve silme koruma kuralları kaydedildi.",
        }
    }

    pub fn settings_trash_emptied_msg(&self) -> &'static str {
        match self {
            Self::English => "Trash emptied permanently.",
            Self::Turkish => "Çöp kutusu kalıcı olarak boşaltıldı.",
        }
    }

    pub fn settings_invalid_number_msg(&self) -> &'static str {
        match self {
            Self::English => "Please enter valid non-negative integers within allowed limits.",
            Self::Turkish => {
                "Lütfen izin verilen sınırlar içinde geçerli negatif olmayan tam sayılar girin."
            }
        }
    }

    // --- Custom Sync Folders Translations ---

    pub fn custom_folders_title(&self) -> &'static str {
        match self {
            Self::English => "Custom Synced Folders",
            Self::Turkish => "Özel Eşitlenen Klasörler",
        }
    }

    pub fn custom_folders_subtitle(&self) -> &'static str {
        match self {
            Self::English => "Add any local folder to sync bidirectionally under vault/custom/<name>",
            Self::Turkish => "Bilgisayardaki herhangi bir klasörü kasa içinde vault/custom/<ad> altına çift yönlü eşitleyin",
        }
    }

    pub fn custom_folders_empty(&self) -> &'static str {
        match self {
            Self::English => "No custom folders added yet.",
            Self::Turkish => "Henüz özel klasör eklenmedi.",
        }
    }

    pub fn custom_folders_browse_btn(&self) -> &'static str {
        match self {
            Self::English => "Browse...",
            Self::Turkish => "Gözat...",
        }
    }

    pub fn custom_folders_path_placeholder(&self) -> &'static str {
        match self {
            Self::English => "/path/to/folder or ~/Projects",
            Self::Turkish => "/klasor/yolu veya ~/Projeler",
        }
    }

    pub fn custom_folders_alias_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Vault folder name (optional)",
            Self::Turkish => "Kasa klasör adı (isteğe bağlı)",
        }
    }

    pub fn custom_folders_add_btn(&self) -> &'static str {
        match self {
            Self::English => "Add Folder",
            Self::Turkish => "Klasör Ekle",
        }
    }

    pub fn custom_folders_adding_btn(&self) -> &'static str {
        match self {
            Self::English => "Adding...",
            Self::Turkish => "Ekleniyor...",
        }
    }

    pub fn custom_folders_remove_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Remove from sync tracking (files are kept)",
            Self::Turkish => "Eşitleme listesinden kaldır (dosyalar silinmez)",
        }
    }

    pub fn custom_folders_added_msg(&self) -> &'static str {
        match self {
            Self::English => "Custom folder added and queued for sync.",
            Self::Turkish => "Özel klasör eklendi ve eşitleme kuyruğuna alındı.",
        }
    }

    pub fn custom_folders_removed_msg(&self) -> &'static str {
        match self {
            Self::English => "Custom folder removed from sync tracking.",
            Self::Turkish => "Özel klasör eşitleme listesinden kaldırıldı.",
        }
    }

    // --- Network & Bandwidth Translations ---

    pub fn settings_network_section(&self) -> &'static str {
        match self {
            Self::English => "Network & Bandwidth",
            Self::Turkish => "Ağ ve Bant Genişliği",
        }
    }

    pub fn settings_network_desc(&self) -> &'static str {
        match self {
            Self::English => "Transfer speed limits and metered-network sync protection",
            Self::Turkish => "Aktarım hız sınırları ve tarifeli ağ eşitleme koruması",
        }
    }

    pub fn settings_upload_limit_label(&self) -> &'static str {
        match self {
            Self::English => "Upload Speed Limit (KB/s)",
            Self::Turkish => "Yükleme Hız Sınırı (KB/s)",
        }
    }

    pub fn settings_upload_limit_desc(&self) -> &'static str {
        match self {
            Self::English => "Maximum upload rate in KiB/s applied live to rclone (0 = Unlimited)",
            Self::Turkish => "rclone için canlı uygulanan azami yükleme hızı KiB/s (0 = Sınırsız)",
        }
    }

    pub fn settings_download_limit_label(&self) -> &'static str {
        match self {
            Self::English => "Download Speed Limit (KB/s)",
            Self::Turkish => "İndirme Hız Sınırı (KB/s)",
        }
    }

    pub fn settings_download_limit_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Maximum download rate in KiB/s applied live to rclone (0 = Unlimited)"
            }
            Self::Turkish => "rclone için canlı uygulanan azami indirme hızı KiB/s (0 = Sınırsız)",
        }
    }

    pub fn settings_pause_on_metered_label(&self) -> &'static str {
        match self {
            Self::English => "Pause Sync on Metered Connections",
            Self::Turkish => "Tarifeli Bağlantılarda Eşitlemeyi Duraklat",
        }
    }

    pub fn settings_pause_on_metered_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Skip scheduled background syncs when NetworkManager reports a metered network"
            }
            Self::Turkish => {
                "NetworkManager tarifeli ağ bildirdiğinde zamanlanmış arka plan eşitlemelerini atla"
            }
        }
    }

    pub fn settings_metered_badge(&self) -> &'static str {
        match self {
            Self::English => "Metered connection active",
            Self::Turkish => "Tarifeli bağlantı algılandı",
        }
    }

    pub fn settings_save_network_btn(&self) -> &'static str {
        match self {
            Self::English => "Save Network Settings",
            Self::Turkish => "Ağ Ayarlarını Kaydet",
        }
    }

    pub fn settings_network_saved_msg(&self) -> &'static str {
        match self {
            Self::English => "Network & bandwidth settings saved and applied.",
            Self::Turkish => "Ağ ve bant genişliği ayarları kaydedildi ve uygulandı.",
        }
    }

    // --- About & Update Check Translations ---

    pub fn settings_about_section(&self) -> &'static str {
        match self {
            Self::English => "About AkSync",
            Self::Turkish => "AkSync Hakkında",
        }
    }

    pub fn settings_about_desc(&self) -> &'static str {
        match self {
            Self::English => {
                "Application version, build metadata, license, and manual update check"
            }
            Self::Turkish => {
                "Uygulama sürümü, derleme bilgileri, lisans ve el ile güncelleme denetimi"
            }
        }
    }

    pub fn settings_about_version_label(&self) -> &'static str {
        match self {
            Self::English => "Version",
            Self::Turkish => "Sürüm",
        }
    }

    pub fn settings_about_author_label(&self) -> &'static str {
        match self {
            Self::English => "Author",
            Self::Turkish => "Geliştirici",
        }
    }

    pub fn settings_about_compiler_label(&self) -> &'static str {
        match self {
            Self::English => "Compiler",
            Self::Turkish => "Derleyici",
        }
    }

    pub fn settings_about_build_time_label(&self) -> &'static str {
        match self {
            Self::English => "Build Time",
            Self::Turkish => "Derleme Zamanı",
        }
    }

    pub fn settings_about_target_label(&self) -> &'static str {
        match self {
            Self::English => "Target / Profile",
            Self::Turkish => "Hedef / Profil",
        }
    }

    pub fn settings_about_stack_label(&self) -> &'static str {
        match self {
            Self::English => "Tech Stack",
            Self::Turkish => "Teknoloji Yığını",
        }
    }

    pub fn settings_about_license_label(&self) -> &'static str {
        match self {
            Self::English => "License",
            Self::Turkish => "Lisans",
        }
    }

    pub fn settings_about_repo_btn(&self) -> &'static str {
        match self {
            Self::English => "GitHub Repository",
            Self::Turkish => "GitHub Deposu",
        }
    }

    pub fn settings_about_check_updates_btn(&self) -> &'static str {
        match self {
            Self::English => "Check for Updates",
            Self::Turkish => "Güncellemeleri Denetle",
        }
    }

    pub fn settings_about_checking_updates_btn(&self) -> &'static str {
        match self {
            Self::English => "Checking...",
            Self::Turkish => "Denetleniyor...",
        }
    }

    pub fn settings_about_up_to_date(&self, ver: &str) -> String {
        match self {
            Self::English => format!("Up to date (v{ver})"),
            Self::Turkish => format!("Güncel (v{ver})"),
        }
    }

    pub fn settings_about_update_available(&self, ver: &str) -> String {
        match self {
            Self::English => format!("Update available: v{ver}"),
            Self::Turkish => format!("Güncelleme mevcut: v{ver}"),
        }
    }

    pub fn settings_about_view_release_btn(&self) -> &'static str {
        match self {
            Self::English => "View Release",
            Self::Turkish => "Sürümü Görüntüle",
        }
    }

    // --- Sync Activity Log Translations ---

    pub fn activity_title(&self) -> &'static str {
        match self {
            Self::English => "Sync Activity",
            Self::Turkish => "Eşitleme Etkinliği",
        }
    }

    pub fn activity_subtitle(&self) -> &'static str {
        match self {
            Self::English => {
                "Recent file transfers, conflicts, and deletions recorded during sync (up to 200 entries)"
            }
            Self::Turkish => {
                "Eşitleme sırasında kaydedilen son dosya aktarımları, çakışmalar ve silmeler (en fazla 200 kayıt)"
            }
        }
    }

    pub fn activity_refresh_btn(&self) -> &'static str {
        match self {
            Self::English => "Refresh",
            Self::Turkish => "Yenile",
        }
    }

    pub fn activity_clear_btn(&self) -> &'static str {
        match self {
            Self::English => "Clear Log",
            Self::Turkish => "Günlüğü Temizle",
        }
    }

    pub fn activity_clearing_btn(&self) -> &'static str {
        match self {
            Self::English => "Clearing...",
            Self::Turkish => "Temizleniyor...",
        }
    }

    pub fn activity_filter_all(&self) -> &'static str {
        match self {
            Self::English => "All",
            Self::Turkish => "Tümü",
        }
    }

    pub fn activity_filter_transfers(&self) -> &'static str {
        match self {
            Self::English => "Transfers",
            Self::Turkish => "Aktarımlar",
        }
    }

    pub fn activity_filter_conflicts(&self) -> &'static str {
        match self {
            Self::English => "Conflicts",
            Self::Turkish => "Çakışmalar",
        }
    }

    pub fn activity_filter_trash(&self) -> &'static str {
        match self {
            Self::English => "Trash / Deleted",
            Self::Turkish => "Çöp / Silinenler",
        }
    }

    pub fn activity_empty(&self) -> &'static str {
        match self {
            Self::English => "No sync activity recorded yet.",
            Self::Turkish => "Henüz kaydedilmiş bir eşitleme etkinliği yok.",
        }
    }

    pub fn activity_empty_filtered(&self) -> &'static str {
        match self {
            Self::English => "No entries match the selected filter.",
            Self::Turkish => "Seçili filtreyle eşleşen kayıt bulunamadı.",
        }
    }

    pub fn activity_badge_uploaded(&self) -> &'static str {
        match self {
            Self::English => "Uploaded",
            Self::Turkish => "Yüklendi",
        }
    }

    pub fn activity_badge_downloaded(&self) -> &'static str {
        match self {
            Self::English => "Downloaded",
            Self::Turkish => "İndirildi",
        }
    }

    pub fn activity_badge_trashed(&self) -> &'static str {
        match self {
            Self::English => "Moved to Trash",
            Self::Turkish => "Çöp Kutusuna Taşındı",
        }
    }

    pub fn activity_badge_deleted_local(&self) -> &'static str {
        match self {
            Self::English => "Deleted Locally",
            Self::Turkish => "Yerelden Silindi",
        }
    }

    pub fn activity_badge_conflict(&self) -> &'static str {
        match self {
            Self::English => "Conflict",
            Self::Turkish => "Çakışma",
        }
    }

    pub fn activity_badge_blocked(&self) -> &'static str {
        match self {
            Self::English => "Blocked",
            Self::Turkish => "Engellendi",
        }
    }

    pub fn activity_cleared_msg(&self) -> &'static str {
        match self {
            Self::English => "Sync activity log cleared.",
            Self::Turkish => "Eşitleme etkinlik günlüğü temizlendi.",
        }
    }

    pub fn activity_conflict_detail(&self, copy_name: &str) -> String {
        match self {
            Self::English => format!("Conflict copy: {copy_name}"),
            Self::Turkish => format!("Çakışma kopyası: {copy_name}"),
        }
    }

    pub fn activity_scope_custom(&self) -> &'static str {
        match self {
            Self::English => "Custom",
            Self::Turkish => "Özel",
        }
    }

    pub fn translate_error(&self, err: &str) -> String {
        let clean = err.trim();
        match self {
            Self::Turkish => {
                if clean.contains("already exists in cloud storage")
                    || clean.contains("already exists in Google Drive")
                {
                    "Bu isimde bir kasa bulut depolamada zaten mevcut. Lütfen farklı bir kasa adı seçin veya mevcut kasayı kurtarın.".to_string()
                } else if clean.contains("Invalid master password") {
                    "Geçersiz ana şifre. Lütfen şifrenizi kontrol edin.".to_string()
                } else if clean.contains("Invalid recovery key") {
                    "Geçersiz kurtarma anahtarı.".to_string()
                } else if clean.contains("Invalid current master password") {
                    "Mevcut ana şifre hatalı.".to_string()
                } else if clean.contains("Daemon offline") || clean.contains("socket") {
                    "Arka plan servisi çevrimdışı. Bağlanılamadı.".to_string()
                } else if clean.contains("Vault has not been initialized") {
                    "Kasa henüz başlatılmamış.".to_string()
                } else if clean.contains("Mass deletion blocked") {
                    if let Some((folder_part, rest)) = clean
                        .strip_prefix("Mass deletion blocked in '")
                        .and_then(|s| s.split_once("': "))
                    {
                        format!(
                            "'{}' klasöründe toplu silme engellendi: {}",
                            folder_part,
                            rest.replace(
                                "deletions exceed safety limit of",
                                "silme işlemi güvenlik sınırını aşıyor:"
                            )
                        )
                    } else {
                        "Güvenlik sınırı aşıldığı için toplu silme engellendi.".to_string()
                    }
                } else if clean.contains("Cannot empty trash while vault is locked") {
                    "Kasa kilitliyken veya bağlı değilken çöp kutusu boşaltılamaz.".to_string()
                } else if clean.contains("Trash retention days must be") {
                    "Çöp kutusu saklama süresi 0 ile 3650 gün arasında olmalıdır.".to_string()
                } else if clean.contains("Max trash size must be") {
                    "Azami çöp kutusu boyutu 0 ile 1048576 MiB arasında olmalıdır.".to_string()
                } else if clean.contains("Max delete threshold must be") {
                    "Toplu silme sınırı 0 ile 1000000 arasında olmalıdır.".to_string()
                } else if clean.contains("No native folder picker") {
                    "Yerel klasör seçici (kdialog/zenity) bulunamadı; lütfen klasör yolunu elle yazın.".to_string()
                } else if clean.contains("Local folder path cannot be empty") {
                    "Klasör yolu boş olamaz.".to_string()
                } else if clean.contains("Custom folder path must be an absolute path") {
                    "Özel klasör yolu mutlak bir yol olmalı (veya ~/ ile başlamalıdır).".to_string()
                } else if clean.contains("Folder does not exist or is inaccessible") {
                    "Klasör mevcut değil veya erişilemiyor.".to_string()
                } else if clean.contains("Symlinks cannot be added as custom sync folders") {
                    "Sembolik bağlantılar (symlink) özel eşitleme klasörü olarak eklenemez."
                        .to_string()
                } else if clean.contains("Selected path is not a directory") {
                    "Seçilen yol bir klasör değil.".to_string()
                } else if clean.contains("Cannot sync protected system or root directory")
                    || clean.contains("Cannot sync $HOME root")
                {
                    "Kök dizin, ev dizini kökü veya korumalı sistem dizinleri eşitlenemez."
                        .to_string()
                } else if clean.contains("overlaps with a protected AkSync") {
                    "Bu yol kasa veya korumalı AkSync dizinleriyle çakışıyor (sonsuz döngü koruması).".to_string()
                } else if clean.contains("already managed under Synced Home Folders") {
                    "Bu klasör zaten Eşitlenen Ev Klasörleri bölümünde yönetiliyor.".to_string()
                } else if clean.contains("overlaps with an enabled Home Folder") {
                    "Bu yol seçili bir Ev Klasörü ile çakışıyor.".to_string()
                } else if clean.contains("overlaps with existing custom folder")
                    || clean.contains("A custom folder with this path or alias already exists")
                {
                    "Bu yol veya kasa adı mevcut başka bir özel eşitleme klasörüyle çakışıyor."
                        .to_string()
                } else if clean.contains("already exists; please choose a distinct alias") {
                    "Bu isimde bir özel klasör zaten var; lütfen farklı bir kasa klasör adı girin."
                        .to_string()
                } else if clean.contains("Invalid custom folder name") {
                    "Geçersiz kasa klasör adı (en fazla 128 bayt, '/', '\\' veya '.aksync_' olmadan girin).".to_string()
                } else if clean.contains("Bandwidth limit must be") {
                    "Bant genişliği sınırı 0 ile 10485760 KB/s arasında olmalıdır.".to_string()
                } else if clean.contains("Failed to clear sync activity log") {
                    "Eşitleme etkinlik günlüğü temizlenemedi.".to_string()
                } else if clean.contains("Bucket name is required") {
                    "S3 uyumlu depolama için Bucket (kova) adı zorunludur.".to_string()
                } else if clean.contains("Endpoint URL is required") {
                    "AWS dışındaki S3 sağlayıcıları için Uç Nokta (Endpoint) URL'si zorunludur."
                        .to_string()
                } else if clean.contains("Access Key ID is required") {
                    "S3 depolama için Access Key ID zorunludur.".to_string()
                } else if clean.contains("Secret Access Key is required") {
                    "S3 depolama için Secret Access Key zorunludur.".to_string()
                } else if clean.contains("WebDAV URL must start with http:// or https://") {
                    "WebDAV URL'si http:// veya https:// ile başlamalıdır.".to_string()
                } else if clean.contains("Username is required for WebDAV") {
                    "WebDAV için kullanıcı adı zorunludur.".to_string()
                } else if clean.contains("Password is required for WebDAV") {
                    "WebDAV için şifre zorunludur.".to_string()
                } else if clean.contains("Please select an existing rclone remote") {
                    "Lütfen mevcut bir rclone uzak konumu seçin.".to_string()
                } else if clean.contains("was not found in rclone listremotes") {
                    "Seçilen rclone uzak konumu rclone yapılandırmasında bulunamadı.".to_string()
                } else if clean.contains("Connectivity check timed out") {
                    "Bağlantı doğrulaması zaman aşımına uğradı. Lütfen ağ ve sunucu bilgilerini kontrol edin.".to_string()
                } else if clean.contains("Connectivity check failed") {
                    format!("Bağlantı doğrulaması başarısız: {clean}")
                } else if clean.contains("Remote name must be")
                    || clean.contains("Remote name may only contain")
                {
                    "Uzak konum adı yalnızca 1-64 karakter arası ASCII harf, rakam, '_' ve '-' içerebilir.".to_string()
                } else if clean.contains("Root prefix cannot contain") {
                    "Kök ön ek '..' veya geçersiz karakterler içeremez.".to_string()
                } else {
                    clean.to_string()
                }
            }
            Self::English => {
                if clean.contains("already exists in Google Drive") {
                    "A vault with this name already exists in cloud storage. Please choose a different name or recover the existing vault.".to_string()
                } else if clean.contains("Invalid master password") {
                    "Invalid master password. Please check your password.".to_string()
                } else if clean.contains("Invalid recovery key") {
                    "Invalid recovery key.".to_string()
                } else if clean.contains("Invalid current master password") {
                    "Current master password is incorrect.".to_string()
                } else {
                    clean.to_string()
                }
            }
        }
    }
}
