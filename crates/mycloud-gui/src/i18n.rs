use leptos::{ReadSignal, SignalGet};

use crate::tauri_bridge::OpeningProgress;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    Turkish,
}

/// A text that follows the chosen language, for the components.
pub fn tr(
    lang: ReadSignal<Language>,
    text: fn(&Language) -> &'static str,
) -> impl Fn() -> &'static str + Copy + 'static {
    move || text(&lang.get())
}

impl Language {
    pub const ALL: [Self; 2] = [Self::English, Self::Turkish];

    /// Name of the language in itself, so that everybody finds their own
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Turkish => "Türkçe",
        }
    }

    pub fn nav_pages(&self) -> &'static str {
        match self {
            Self::English => "Pages",
            Self::Turkish => "Sayfalar",
        }
    }

    pub fn cancel_btn(&self) -> &'static str {
        match self {
            Self::English => "Cancel",
            Self::Turkish => "Vazgeç",
        }
    }

    pub fn cannot_be_undone(&self) -> &'static str {
        match self {
            Self::English => "This cannot be undone.",
            Self::Turkish => "Bu işlem geri alınamaz.",
        }
    }

    pub fn settings_empty_trash_question(&self) -> &'static str {
        match self {
            Self::English => "Delete everything in the Trash of the vault?",
            Self::Turkish => "Kasanın çöp kutusundaki her şey silinsin mi?",
        }
    }

    pub fn versions_delete_question(&self) -> &'static str {
        match self {
            Self::English => "Delete all old versions?",
            Self::Turkish => "Tüm eski sürümler silinsin mi?",
        }
    }

    pub fn state_setup_required(&self) -> &'static str {
        match self {
            Self::English => "Setup required",
            Self::Turkish => "Kurulum gerekli",
        }
    }

    pub fn state_connecting(&self) -> &'static str {
        match self {
            Self::English => "Opening vault and connecting to cloud...",
            Self::Turkish => "Kasa açılıyor, buluta bağlanılıyor...",
        }
    }

    pub fn state_idle(&self) -> &'static str {
        match self {
            Self::English => "All files up to date",
            Self::Turkish => "Tüm dosyalar güncel",
        }
    }

    pub fn status_not_checked_yet(&self) -> &'static str {
        match self {
            Self::English => "Sync not complete yet",
            Self::Turkish => "Eşitleme henüz tamamlanmadı",
        }
    }

    pub fn status_not_checked_yet_hint(&self) -> &'static str {
        match self {
            Self::English => "It continues by itself with the next check.",
            Self::Turkish => "Bir sonraki denetimde kendiliğinden devam eder.",
        }
    }

    pub fn state_syncing(&self) -> &'static str {
        match self {
            Self::English => "Finding and syncing changes...",
            Self::Turkish => "Değişiklikler aranıyor ve eşitleniyor...",
        }
    }

    pub fn state_paused(&self) -> &'static str {
        match self {
            Self::English => "Sync paused",
            Self::Turkish => "Eşitleme duraklatıldı",
        }
    }

    pub fn state_paused_hint(&self) -> &'static str {
        match self {
            Self::English => "Click Resume to continue.",
            Self::Turkish => "Devam etmek için Sürdür'e tıklayın.",
        }
    }

    pub fn state_locked(&self) -> &'static str {
        match self {
            Self::English => "Vault locked",
            Self::Turkish => "Kasa kilitli",
        }
    }

    pub fn state_locked_hint(&self) -> &'static str {
        match self {
            Self::English => "Enter your vault password to access your files.",
            Self::Turkish => "Dosyalarınıza erişmek için kasa şifrenizi girin.",
        }
    }

    pub fn state_offline(&self) -> &'static str {
        match self {
            Self::English => "Background service is not running",
            Self::Turkish => "Arka plan hizmeti çalışmıyor",
        }
    }

    pub fn state_offline_hint(&self) -> &'static str {
        match self {
            Self::English => "Connects automatically when the background service starts.",
            Self::Turkish => "Hizmet başlatıldığında bağlantı otomatik kurulur.",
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
            Self::English => "Enter your vault password to access your files and start syncing.",
            Self::Turkish => {
                "Şifreli dosyalarınıza erişmek ve eşitlemeyi başlatmak için kasa şifrenizi girin."
            }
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
            Self::English => "Unlocking vault...",
            Self::Turkish => "Kasa açılıyor...",
        }
    }

    pub fn unlock_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Enter Master Password...",
            Self::Turkish => "Ana Şifreyi Girin...",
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
            Self::English => {
                "Selected folders are kept in the encrypted vault, in the direction chosen for each"
            }
            Self::Turkish => {
                "Seçili klasörler, her biri için seçilen yönde şifreli kasayla eşitlenir"
            }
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

    pub fn sync_folders_empty(&self) -> &'static str {
        match self {
            Self::English => "No folders detected in home directory",
            Self::Turkish => "Home dizininde klasör bulunamadı",
        }
    }

    pub fn sync_direction_both(&self) -> &'static str {
        match self {
            Self::English => "Both directions",
            Self::Turkish => "Çift yönlü",
        }
    }

    pub fn sync_direction_upload_only(&self) -> &'static str {
        match self {
            Self::English => "Upload only",
            Self::Turkish => "Yalnızca yükle",
        }
    }

    pub fn sync_direction_upload_only_hint(&self) -> &'static str {
        match self {
            Self::English => "Upload only: files in this folder are backed up, and AkSync never changes, replaces or deletes them here. Changes that other computers make in the vault are not taken over. A file that you delete here goes to the Trash of the vault.",
            Self::Turkish => "Yalnızca yükle: bu klasördeki dosyalar yedeklenir; AkSync buradaki dosyaları asla değiştirmez, yerine başkasını koymaz veya silmez. Diğer bilgisayarların kasada yaptığı değişiklikler buraya alınmaz. Burada sildiğiniz dosya kasanın çöp kutusuna gider.",
        }
    }

    pub fn versions_section(&self) -> &'static str {
        match self {
            Self::English => "Old Versions of Files",
            Self::Turkish => "Dosyaların Eski Sürümleri",
        }
    }

    pub fn versions_desc(&self) -> &'static str {
        match self {
            Self::English => "When a file in a synced folder changes, its previous version is kept in the Trash of the vault, in the folder _versions: at most 10 per file and one per hour, for files up to 500 MB.",
            Self::Turkish => "Eşitlenen klasördeki bir dosya değişince önceki sürümü kasanın çöp kutusundaki _versions klasöründe saklanır: dosya başına en çok 10, saatte en çok bir sürüm; 500 MB üstü dosyalar saklanmaz.",
        }
    }

    pub fn versions_unsupported(&self) -> &'static str {
        match self {
            Self::English => "This cloud cannot copy files by itself, so no old versions are kept in the vault.",
            Self::Turkish => "Bu bulut dosyaları kendi içinde kopyalayamıyor; bu yüzden kasada eski sürüm saklanmaz.",
        }
    }

    pub fn versions_enabled_label(&self) -> &'static str {
        match self {
            Self::English => "Keep old versions",
            Self::Turkish => "Eski sürümleri sakla",
        }
    }

    pub fn versions_days_label(&self) -> &'static str {
        match self {
            Self::English => "Keep for (days)",
            Self::Turkish => "Saklama süresi (gün)",
        }
    }

    pub fn versions_size_label(&self) -> &'static str {
        match self {
            Self::English => "Total size (MiB)",
            Self::Turkish => "Toplam boyut (MiB)",
        }
    }

    pub fn versions_zero_hint(&self) -> &'static str {
        match self {
            Self::English => "0 = unlimited",
            Self::Turkish => "0 = sınırsız",
        }
    }

    pub fn versions_usage_label(&self) -> &'static str {
        match self {
            Self::English => "In use",
            Self::Turkish => "Kullanım",
        }
    }

    pub fn versions_delete_btn(&self) -> &'static str {
        match self {
            Self::English => "Delete old versions",
            Self::Turkish => "Eski sürümleri sil",
        }
    }

    pub fn save_btn(&self) -> &'static str {
        match self {
            Self::English => "Save",
            Self::Turkish => "Kaydet",
        }
    }

    pub fn settings_unsaved_msg(&self) -> &'static str {
        match self {
            Self::English => "Some settings are not saved yet.",
            Self::Turkish => "Kaydedilmemiş ayarlar var.",
        }
    }

    pub fn settings_discard_btn(&self) -> &'static str {
        match self {
            Self::English => "Discard",
            Self::Turkish => "Vazgeç",
        }
    }

    pub fn settings_saved_msg(&self) -> &'static str {
        match self {
            Self::English => "Settings saved.",
            Self::Turkish => "Ayarlar kaydedildi.",
        }
    }

    pub fn scale_system(&self) -> &'static str {
        match self {
            Self::English => "System default",
            Self::Turkish => "Sistem varsayılanı",
        }
    }

    pub fn switch_on(&self) -> &'static str {
        match self {
            Self::English => "On",
            Self::Turkish => "Açık",
        }
    }

    pub fn switch_off(&self) -> &'static str {
        match self {
            Self::English => "Off",
            Self::Turkish => "Kapalı",
        }
    }

    pub fn sync_hidden_label(&self) -> &'static str {
        match self {
            Self::English => "Sync hidden files",
            Self::Turkish => "Gizli dosyaları eşitle",
        }
    }

    pub fn excluded_names_label(&self) -> &'static str {
        match self {
            Self::English => "Leave out",
            Self::Turkish => "Eşitleme dışında",
        }
    }

    pub fn excluded_names_hint(&self) -> &'static str {
        match self {
            Self::English => {
                "Names of files and folders, separated by commas. Copies in the vault stay."
            }
            Self::Turkish => "Virgülle ayrılmış dosya ve klasör adları. Kasadaki kopyalar kalır.",
        }
    }

    pub fn folder_settings_btn(&self) -> &'static str {
        match self {
            Self::English => "Folder settings",
            Self::Turkish => "Klasör ayarları",
        }
    }

    pub fn folder_settings_badge(&self) -> &'static str {
        match self {
            Self::English => "Own settings",
            Self::Turkish => "Özel ayarlı",
        }
    }

    pub fn folder_settings_hint(&self) -> &'static str {
        match self {
            Self::English => "Empty fields follow the general settings.",
            Self::Turkish => "Boş alanlar genel ayarları izler.",
        }
    }

    pub fn folder_settings_deletions_label(&self) -> &'static str {
        match self {
            Self::English => "Deletions at once",
            Self::Turkish => "Tek seferde silme sınırı",
        }
    }

    pub fn folder_settings_deletions_hint(&self) -> &'static str {
        match self {
            Self::English => "Above this the folder is not synced. 0 = unlimited",
            Self::Turkish => "Aşılırsa klasör eşitlenmez. 0 = sınırsız",
        }
    }

    pub fn folder_settings_trash_group(&self) -> &'static str {
        match self {
            Self::English => "Trash",
            Self::Turkish => "Çöp kutusu",
        }
    }

    pub fn folder_settings_versions_group(&self) -> &'static str {
        match self {
            Self::English => "Old versions",
            Self::Turkish => "Eski sürümler",
        }
    }

    pub fn folder_settings_keep_label(&self) -> &'static str {
        match self {
            Self::English => "Keep",
            Self::Turkish => "Sakla",
        }
    }

    pub fn folder_settings_title(&self, folder: &str) -> String {
        match self {
            Self::English => format!("Settings of “{folder}”"),
            Self::Turkish => format!("“{folder}” ayarları"),
        }
    }

    /// The choice to follow the general setting, with what that is now
    pub fn folder_settings_general_switch(&self, is_on: bool) -> String {
        let state = if is_on {
            self.switch_on()
        } else {
            self.switch_off()
        };
        match self {
            Self::English => format!("General ({state})"),
            Self::Turkish => format!("Genel ayar ({state})"),
        }
    }

    pub fn folder_settings_general_number(&self, value: &str) -> String {
        match self {
            Self::English => format!("General: {value}"),
            Self::Turkish => format!("Genel: {value}"),
        }
    }

    pub fn versions_deleted_msg(&self) -> &'static str {
        match self {
            Self::English => "Old versions deleted.",
            Self::Turkish => "Eski sürümler silindi.",
        }
    }

    pub fn activity_version_kept_detail(&self) -> &'static str {
        match self {
            Self::English => "The old version is in the Trash of the vault",
            Self::Turkish => "Eski sürüm kasanın çöp kutusunda",
        }
    }

    pub fn activity_version_not_kept_detail(&self) -> &'static str {
        match self {
            Self::English => "The old version was not kept",
            Self::Turkish => "Eski sürüm saklanmadı",
        }
    }

    pub fn new_folders_direction_label(&self) -> &'static str {
        match self {
            Self::English => "Direction of new folders",
            Self::Turkish => "Yeni klasörlerin yönü",
        }
    }

    pub fn new_folders_direction_desc(&self) -> &'static str {
        match self {
            Self::English => "Applies to folders that you add from now on. Folders that are already set up keep their direction.",
            Self::Turkish => "Bundan sonra ekleyeceğiniz klasörler için geçerlidir. Kurulu klasörlerin yönü değişmez.",
        }
    }

    pub fn sync_settings_section(&self) -> &'static str {
        match self {
            Self::English => "Synchronization",
            Self::Turkish => "Eşitleme",
        }
    }

    pub fn settings_desktop_section(&self) -> &'static str {
        match self {
            Self::English => "Desktop",
            Self::Turkish => "Masaüstü",
        }
    }

    pub fn settings_file_manager_places_label(&self) -> &'static str {
        match self {
            Self::English => "Show in file manager",
            Self::Turkish => "Dosya yöneticisinde göster",
        }
    }

    pub fn settings_file_manager_places_desc(&self) -> &'static str {
        match self {
            Self::English => "Adds the cloud drive and the vault as network places. Large copies are more reliable through a synced folder.",
            Self::Turkish => "Bulut sürücüsünü ve kasayı ağ konumu olarak ekler. Büyük kopyalar için eşitlenen klasör daha güvenilirdir.",
        }
    }

    pub fn direction_question_title(&self) -> &'static str {
        match self {
            Self::English => "Download these folders here, too?",
            Self::Turkish => "Bu klasörler buraya da indirilsin mi?",
        }
    }

    pub fn direction_question_text(&self) -> &'static str {
        match self {
            Self::English => "The vault already has files in these new folders. The selected ones are synced in both directions, so their files are downloaded to this computer. The others are only uploaded.",
            Self::Turkish => "Bu yeni klasörlerin kasada zaten dosyaları var. Seçili olanlar çift yönlü eşitlenir ve dosyaları bu bilgisayara indirilir. Diğerleri yalnızca yüklenir.",
        }
    }

    pub fn direction_question_download(&self) -> &'static str {
        match self {
            Self::English => "Download selected",
            Self::Turkish => "Seçilenleri indir",
        }
    }

    pub fn direction_question_none(&self) -> &'static str {
        match self {
            Self::English => "Upload only",
            Self::Turkish => "Hiçbirini indirme",
        }
    }

    // --- Setup Wizard Translations ---

    pub fn wizard_title(&self) -> &'static str {
        match self {
            Self::English => "Welcome to AkSync",
            Self::Turkish => "AkSync'e Hoş Geldiniz",
        }
    }

    pub fn wizard_badge_connected(&self) -> &'static str {
        match self {
            Self::English => "Connected",
            Self::Turkish => "Bağlandı",
        }
    }

    pub fn wizard_badge_found_in_cloud(&self) -> &'static str {
        match self {
            Self::English => "Found in Cloud",
            Self::Turkish => "Bulutta Bulundu",
        }
    }

    pub fn wizard_recovery_key_empty(&self) -> &'static str {
        match self {
            Self::English => "Please enter the recovery key.",
            Self::Turkish => "Lütfen kurtarma anahtarını girin.",
        }
    }

    pub fn optional_placeholder(&self) -> &'static str {
        match self {
            Self::English => "Optional",
            Self::Turkish => "İsteğe bağlı",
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

    pub fn settings_language(&self) -> &'static str {
        match self {
            Self::English => "Interface Language",
            Self::Turkish => "Arayüz Dili",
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

    pub fn settings_api_reauth_hint(&self) -> &'static str {
        match self {
            Self::English => "Note: Changing Client ID or Secret requires re-authorizing with Google so your OAuth token matches the new API credentials.",
            Self::Turkish => "Not: Özel API (Client ID / Secret) değiştirdiğinizde, OAuth anahtarının yeni API ile eşleşmesi için Google ile yeniden yetkilendirme yapılır.",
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

    pub fn vault_auto_unlock_waiting(&self) -> &'static str {
        match self {
            Self::English => {
                "Waiting for the desktop key store to unlock automatically. You can also enter your password now."
            }
            Self::Turkish => {
                "Otomatik açma için masaüstü anahtar deposu bekleniyor. Şifrenizi girerek şimdi de açabilirsiniz."
            }
        }
    }

    pub fn settings_auto_unlock_section(&self) -> &'static str {
        match self {
            Self::English => "Automatic Unlock",
            Self::Turkish => "Otomatik Kasa Açma",
        }
    }

    pub fn settings_auto_unlock_label(&self) -> &'static str {
        match self {
            Self::English => "Open the vault by itself on this computer",
            Self::Turkish => "Bu bilgisayarda kasayı kendiliğinden aç",
        }
    }

    pub fn settings_auto_unlock_hint(&self) -> &'static str {
        match self {
            Self::English => {
                "The key is kept in the key store of your desktop. Anyone who can use your session can open the vault."
            }
            Self::Turkish => {
                "Anahtar, masaüstünün anahtar deposunda saklanır. Oturumunu kullanabilen herkes kasayı açabilir."
            }
        }
    }

    pub fn settings_auto_unlock_unavailable_hint(&self) -> &'static str {
        match self {
            Self::English => "No desktop key store is available.",
            Self::Turkish => "Kullanılabilir bir masaüstü anahtar deposu yok.",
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
            Self::English => "On a metered connection",
            Self::Turkish => "Tarifeli bağlantı kullanılıyor",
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
            Self::English => "Target",
            Self::Turkish => "Hedef",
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
            Self::English => "History",
            Self::Turkish => "Geçmiş",
        }
    }

    pub fn activity_subtitle(&self) -> &'static str {
        match self {
            Self::English => {
                "The last 1,000 uploads, 1,000 downloads and 1,000 other events. An upload appears once confirmed in the cloud."
            }
            Self::Turkish => {
                "Son 1.000 yükleme, 1.000 indirme ve 1.000 diğer olay. Yükleme, buluttan onay alınca listeye girer."
            }
        }
    }

    pub fn activity_clear_btn(&self) -> &'static str {
        match self {
            Self::English => "Clear history",
            Self::Turkish => "Geçmişi Temizle",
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

    pub fn activity_filter_uploads(&self) -> &'static str {
        match self {
            Self::English => "Upload history",
            Self::Turkish => "Yükleme geçmişi",
        }
    }

    pub fn activity_filter_downloads(&self) -> &'static str {
        match self {
            Self::English => "Download history",
            Self::Turkish => "İndirme geçmişi",
        }
    }

    pub fn activity_filter_deleted_changed(&self) -> &'static str {
        match self {
            Self::English => "Deleted and changed",
            Self::Turkish => "Silinen ve Değişenler",
        }
    }

    pub fn activity_badge_replaced_in_vault(&self) -> &'static str {
        match self {
            Self::English => "Changed in the vault",
            Self::Turkish => "Kasada değişti",
        }
    }

    pub fn activity_badge_replaced_local(&self) -> &'static str {
        match self {
            Self::English => "Changed here",
            Self::Turkish => "Burada değişti",
        }
    }

    pub fn activity_replaced_local_detail(&self) -> &'static str {
        match self {
            Self::English => "The old version is in the Trash of this computer",
            Self::Turkish => "Eski sürüm bu bilgisayarın çöp kutusunda",
        }
    }

    pub fn activity_show_more(&self, count: u64) -> String {
        match self {
            Self::English => format!("Show more ({count})"),
            Self::Turkish => format!("Daha fazla göster ({count})"),
        }
    }

    pub fn transfers_title(&self) -> &'static str {
        match self {
            Self::English => "In progress",
            Self::Turkish => "Şu an",
        }
    }

    pub fn transfers_none(&self) -> &'static str {
        match self {
            Self::English => "Nothing is being transferred or queued.",
            Self::Turkish => "Şu an aktarılan veya sırada bekleyen dosya yok.",
        }
    }

    pub fn transfers_uploads(&self, count: u64) -> String {
        match self {
            Self::English => format!("Uploads and queue ({count})"),
            Self::Turkish => format!("Yüklenenler ve sıradakiler ({count})"),
        }
    }

    pub fn transfers_uploads_hint(&self) -> &'static str {
        match self {
            Self::English => "Up to 4 files upload at a time.",
            Self::Turkish => "Aynı anda en fazla 4 dosya yüklenir.",
        }
    }

    pub fn transfers_waiting_verification(&self, count: u64) -> String {
        match self {
            Self::English => format!("Uploaded, awaiting cloud confirmation ({count})"),
            Self::Turkish => format!("Yüklendi, buluttan onay bekleniyor ({count})"),
        }
    }

    pub fn transfers_verification_hint(&self) -> &'static str {
        match self {
            Self::English => {
                "Files whose upload finished wait here until the cloud confirms they arrived."
            }
            Self::Turkish => "Yüklemesi biten dosyaların buluta ulaştığı burada onaylanır.",
        }
    }

    pub fn transfers_downloads(&self, count: u64) -> String {
        match self {
            Self::English => format!("Downloads and queue ({count})"),
            Self::Turkish => format!("İndirilenler ve sıradakiler ({count})"),
        }
    }

    pub fn transfers_downloads_hint(&self) -> &'static str {
        match self {
            Self::English => "Files download to this computer in order.",
            Self::Turkish => "Dosyalar sırayla bu bilgisayara indirilir.",
        }
    }

    pub fn transfers_show_all(&self, count: u64) -> String {
        match self {
            Self::English => format!("Show {count} more"),
            Self::Turkish => format!("{count} dosya daha göster"),
        }
    }

    pub fn transfers_show_less(&self) -> &'static str {
        match self {
            Self::English => "Show less",
            Self::Turkish => "Daha az göster",
        }
    }

    pub fn transfers_more(&self, count: u64) -> String {
        match self {
            Self::English => format!("and {count} more files"),
            Self::Turkish => format!("ve {count} dosya daha"),
        }
    }

    pub fn percent(&self, value: u8) -> String {
        match self {
            Self::English => format!("{value}%"),
            Self::Turkish => format!("%{value}"),
        }
    }

    pub fn transfer_running(&self) -> &'static str {
        match self {
            Self::English => "Transferring",
            Self::Turkish => "Aktarılıyor",
        }
    }

    pub fn transfer_uploading(&self) -> &'static str {
        match self {
            Self::English => "Uploading",
            Self::Turkish => "Yükleniyor",
        }
    }

    pub fn transfer_downloading(&self) -> &'static str {
        match self {
            Self::English => "Downloading",
            Self::Turkish => "İndiriliyor",
        }
    }

    pub fn transfer_uploading_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Uploading to the cloud right now.",
            Self::Turkish => "Şu an buluta yükleniyor.",
        }
    }

    pub fn transfer_downloading_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Downloading to this computer right now.",
            Self::Turkish => "Şu an bu bilgisayara indiriliyor.",
        }
    }

    pub fn transfer_waiting(&self) -> &'static str {
        match self {
            Self::English => "Queued",
            Self::Turkish => "Sırada",
        }
    }

    pub fn transfer_waiting_upload_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Waiting in queue; up to 4 files upload at a time.",
            Self::Turkish => "Aynı anda en fazla 4 dosya yüklendiği için sırada bekliyor.",
        }
    }

    pub fn transfer_waiting_download_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Waiting in queue to download.",
            Self::Turkish => "İndirilmek üzere sırada bekliyor.",
        }
    }

    pub fn transfer_waiting_verification_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Waiting in queue for cloud confirmation.",
            Self::Turkish => "Buluttan onay için sırada bekliyor.",
        }
    }

    pub fn transfer_verification_pending(&self) -> &'static str {
        match self {
            Self::English => "Uploaded, awaiting cloud confirmation",
            Self::Turkish => "Yüklendi, buluttan onay bekleniyor",
        }
    }

    pub fn transfer_verification_pending_tooltip(&self) -> &'static str {
        match self {
            Self::English => {
                "Upload finished; the app will soon check with the cloud that the file arrived."
            }
            Self::Turkish => "Yükleme bitti; dosyanın buluta ulaşıp ulaşmadığı birazdan sorulacak.",
        }
    }

    pub fn transfer_verifying(&self) -> &'static str {
        match self {
            Self::English => "Checking in cloud",
            Self::Turkish => "Bulutta kontrol ediliyor",
        }
    }

    pub fn transfer_verifying_tooltip(&self) -> &'static str {
        match self {
            Self::English => "Asking the cloud right now whether the file arrived.",
            Self::Turkish => "Dosyanın buluta ulaşıp ulaşmadığı şu an soruluyor.",
        }
    }

    pub fn transfer_unknown(&self) -> &'static str {
        match self {
            Self::English => "Status unknown",
            Self::Turkish => "Durum bilinmiyor",
        }
    }

    pub fn transfer_unknown_tooltip(&self) -> &'static str {
        match self {
            Self::English => "The background service reported an unrecognized state.",
            Self::Turkish => "Arka plan hizmeti tanınmayan bir durum bildirdi.",
        }
    }

    pub fn transfer_retrying(&self) -> &'static str {
        match self {
            Self::English => "Will retry",
            Self::Turkish => "Tekrar denenecek",
        }
    }

    pub fn transfer_retrying_tooltip(&self) -> &'static str {
        match self {
            Self::English => "The cloud refused this file at least once; it will be tried again.",
            Self::Turkish => "Bulut bu dosyayı en az bir kez reddetti; tekrar denenecek.",
        }
    }

    pub fn activity_filter_conflicts(&self) -> &'static str {
        match self {
            Self::English => "Conflicts",
            Self::Turkish => "Çakışmalar",
        }
    }

    pub fn activity_empty(&self) -> &'static str {
        match self {
            Self::English => "Nothing has happened yet.",
            Self::Turkish => "Henüz kayıt yok.",
        }
    }

    pub fn activity_empty_filtered(&self) -> &'static str {
        match self {
            Self::English => "No entries match the selected filter.",
            Self::Turkish => "Seçili filtreyle eşleşen kayıt bulunamadı.",
        }
    }

    pub fn tray_open_window(&self) -> &'static str {
        match self {
            Self::English => "Open Dashboard",
            Self::Turkish => "Kontrol Panelini Aç",
        }
    }

    pub fn tray_hide_window(&self) -> &'static str {
        match self {
            Self::English => "Hide Dashboard",
            Self::Turkish => "Kontrol Panelini Gizle",
        }
    }

    pub fn tray_open_folder(&self) -> &'static str {
        match self {
            Self::English => "Open Vault Folder",
            Self::Turkish => "Kasa Klasörünü Aç",
        }
    }

    pub fn tray_sync_now(&self) -> &'static str {
        self.sync_now_btn()
    }

    pub fn tray_pause(&self) -> &'static str {
        match self {
            Self::English => "Pause Sync",
            Self::Turkish => "Eşitlemeyi Duraklat",
        }
    }

    pub fn tray_resume(&self) -> &'static str {
        match self {
            Self::English => "Resume Sync",
            Self::Turkish => "Eşitlemeyi Sürdür",
        }
    }

    pub fn tray_quit(&self) -> &'static str {
        match self {
            Self::English => "Quit AkSync",
            Self::Turkish => "AkSync'ten Çık",
        }
    }

    pub fn activity_badge_uploaded(&self) -> &'static str {
        match self {
            Self::English => "To cloud",
            Self::Turkish => "Buluta",
        }
    }

    pub fn activity_badge_downloaded(&self) -> &'static str {
        match self {
            Self::English => "To this computer",
            Self::Turkish => "Bu bilgisayara",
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
            Self::English => "History cleared.",
            Self::Turkish => "Geçmiş temizlendi.",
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

    pub fn activity_blocked_detail(&self, count: u64, limit: u64) -> String {
        match self {
            Self::English => {
                format!("Blocked: {count} deletions exceed the safety limit of {limit}")
            }
            Self::Turkish => {
                format!("Engellendi: {count} silme işlemi {limit} güvenlik sınırını aşıyor")
            }
        }
    }

    // --- Honest sync status, problem details, and skipped items ---

    pub fn status_cloud_unreachable(&self, pending_files: u64) -> String {
        match self {
            Self::English => {
                if pending_files == 0 {
                    "Cannot reach the cloud".to_string()
                } else if pending_files == 1 {
                    "Cannot reach the cloud: 1 file waiting to upload".to_string()
                } else {
                    format!("Cannot reach the cloud: {pending_files} files waiting to upload")
                }
            }
            Self::Turkish => {
                if pending_files == 0 {
                    "Buluta ulaşılamıyor".to_string()
                } else {
                    format!("Buluta ulaşılamıyor: {pending_files} dosya gönderilmeyi bekliyor")
                }
            }
        }
    }

    pub fn status_cloud_unreachable_hint(&self) -> &'static str {
        match self {
            Self::English => "Syncing continues automatically when the connection returns.",
            Self::Turkish => "Bağlantı geri gelince eşitleme otomatik devam eder.",
        }
    }

    pub fn status_problems_count(&self, count: u64) -> String {
        match self {
            Self::English => {
                if count == 1 {
                    "1 item could not be synced".to_string()
                } else {
                    format!("{count} items could not be synced")
                }
            }
            Self::Turkish => format!("{count} öğe eşitlenemedi"),
        }
    }

    /// Shown while the vault opens and rclone goes through the files that are not uploaded yet
    pub fn status_opening(&self, opening: &OpeningProgress) -> String {
        let OpeningProgress {
            total,
            left,
            remaining_secs,
        } = *opening;
        let minutes = remaining_secs.map(|secs| secs.div_ceil(60).max(1));
        match self {
            Self::English => {
                let time = minutes.map_or(String::new(), |min| format!(", about {min} min"));
                format!("Opening vault: {left} of {total} previous uploads left{time}")
            }
            Self::Turkish => {
                let time = minutes.map_or(String::new(), |min| format!(", yaklaşık {min} dk"));
                format!("Kasa açılıyor: önceki yüklemelerden {left}/{total} dosya kaldı{time}")
            }
        }
    }

    pub fn status_opening_hint(&self) -> &'static str {
        match self {
            Self::English => {
                "The vault opens once the files left from the last session are checked. They upload meanwhile."
            }
            Self::Turkish => {
                "Önceki oturumdan kalan dosyalar denetlenince kasa açılır. Bu sırada yüklenmeye devam ederler."
            }
        }
    }

    pub fn transfers_names_later(&self) -> &'static str {
        match self {
            Self::English => "File names appear once the vault finishes opening.",
            Self::Turkish => "Dosya adları kasa açılınca görünür.",
        }
    }

    pub fn status_uploading_left(&self, count: u64, size_str: &str) -> String {
        match self {
            Self::English => {
                if count == 1 {
                    format!("Uploading: 1 file left ({size_str})")
                } else {
                    format!("Uploading: {count} files left ({size_str})")
                }
            }
            Self::Turkish => format!("Yükleniyor: {count} dosya kaldı ({size_str})"),
        }
    }

    pub fn status_uploading_and_verifying(
        &self,
        uploading: u64,
        size_str: &str,
        verifying: u64,
    ) -> String {
        match self {
            Self::English => {
                if uploading == 1 {
                    format!(
                        "Uploading: 1 file left ({size_str}), {verifying} awaiting confirmation"
                    )
                } else {
                    format!(
                        "Uploading: {uploading} files left ({size_str}), {verifying} awaiting confirmation"
                    )
                }
            }
            Self::Turkish => {
                format!(
                    "Yükleniyor: {uploading} dosya kaldı ({size_str}), {verifying} dosya onay bekliyor"
                )
            }
        }
    }

    pub fn status_uploading_hint(&self) -> &'static str {
        match self {
            Self::English => "Up to 4 files upload at a time.",
            Self::Turkish => "Aynı anda en fazla 4 dosya yüklenir.",
        }
    }

    pub fn status_verifying_uploaded(&self, count: u64) -> String {
        match self {
            Self::English => {
                if count == 1 {
                    "Uploaded, awaiting cloud confirmation for 1 file".to_string()
                } else {
                    format!("Uploaded, awaiting cloud confirmation for {count} files")
                }
            }
            Self::Turkish => format!("Yüklendi, {count} dosya için buluttan onay bekleniyor"),
        }
    }

    pub fn status_verifying_uploaded_hint(&self) -> &'static str {
        match self {
            Self::English => "Waiting for the cloud to confirm the files arrived.",
            Self::Turkish => "Bulutun dosyaların ulaştığını onaylaması bekleniyor.",
        }
    }

    pub fn sync_problems_title(&self) -> &'static str {
        match self {
            Self::English => "Sync Problems",
            Self::Turkish => "Eşitleme Sorunları",
        }
    }

    pub fn sync_skipped_toggle(&self, count: u64) -> String {
        match self {
            Self::English => {
                if count == 1 {
                    "Skipped on purpose: 1 item".to_string()
                } else {
                    format!("Skipped on purpose: {count} items")
                }
            }
            Self::Turkish => format!("Bilerek atlananlar: {count} öğe"),
        }
    }

    pub fn sync_and_more(&self, count: u64) -> String {
        match self {
            Self::English => format!("and {count} more"),
            Self::Turkish => format!("ve {count} öğe daha"),
        }
    }

    pub fn sync_problem_badge(&self, code: &str) -> &'static str {
        match (self, code) {
            (Self::English, "read_error") => "Read error",
            (Self::Turkish, "read_error") => "Okuma hatası",
            (Self::English, "write_error") => "Write error",
            (Self::Turkish, "write_error") => "Yazma hatası",
            (Self::English, "type_conflict") => "Type conflict",
            (Self::Turkish, "type_conflict") => "Tür çakışması",
            (Self::English, "no_space") => "No space",
            (Self::Turkish, "no_space") => "Yer yok",
            (Self::English, "too_large") => "Too large",
            (Self::Turkish, "too_large") => "Çok büyük",
            (Self::English, "disk_missing") => "Disk missing",
            (Self::Turkish, "disk_missing") => "Disk bağlı değil",
            (Self::English, "folder_missing") => "Folder missing",
            (Self::Turkish, "folder_missing") => "Klasör yok",
            (Self::English, "unreadable_names") => "Unreadable names",
            (Self::Turkish, "unreadable_names") => "Okunamayan adlar",
            (Self::English, "upload_failing") => "Upload failed",
            (Self::Turkish, "upload_failing") => "Yükleme hatası",
            (Self::English, "mass_deletion") => "Mass deletion",
            (Self::Turkish, "mass_deletion") => "Toplu silme",
            (Self::English, _) => "Error",
            (Self::Turkish, _) => "Hata",
        }
    }

    pub fn sync_problem_reason(
        &self,
        code: &str,
        count: Option<u64>,
        limit: Option<u64>,
    ) -> String {
        match (self, code) {
            (Self::English, "read_error") => "This local file cannot be read.".to_string(),
            (Self::Turkish, "read_error") => "Bu yerel dosya okunamıyor.".to_string(),
            (Self::English, "write_error") => {
                "This file or folder cannot be written.".to_string()
            }
            (Self::Turkish, "write_error") => "Bu dosya veya klasör yazılamıyor.".to_string(),
            (Self::English, "type_conflict") => {
                "A file and a folder have the same name.".to_string()
            }
            (Self::Turkish, "type_conflict") => {
                "Bir dosya ile bir klasör aynı ada sahip.".to_string()
            }
            (Self::English, "no_space") => {
                "Waiting for free space on this computer.".to_string()
            }
            (Self::Turkish, "no_space") => {
                "Bu bilgisayarda boş alan açılması bekleniyor.".to_string()
            }
            (Self::English, "too_large") => {
                "This file is larger than the whole disk of this computer.".to_string()
            }
            (Self::Turkish, "too_large") => {
                "Bu dosya, bu bilgisayarın diskinden daha büyük.".to_string()
            }
            (Self::English, "disk_missing") => {
                "The disk for this folder is not connected.".to_string()
            }
            (Self::Turkish, "disk_missing") => {
                "Bu klasörün bulunduğu disk bağlı değil.".to_string()
            }
            (Self::English, "folder_missing") => "This folder does not exist.".to_string(),
            (Self::Turkish, "folder_missing") => "Bu klasör bulunamıyor.".to_string(),
            (Self::English, "unreadable_names") => {
                "Some names in this vault folder cannot be decrypted.".to_string()
            }
            (Self::Turkish, "unreadable_names") => {
                "Kasa içindeki bu klasörde şifresi çözülemeyen adlar var.".to_string()
            }
            (Self::English, "upload_failing") => {
                "The cloud refused this upload at least three times.".to_string()
            }
            (Self::Turkish, "upload_failing") => {
                "Bulut bu yüklemeyi en az üç kez reddetti.".to_string()
            }
            (Self::English, "mass_deletion") => match (count, limit) {
                (Some(c), Some(l)) => format!(
                    "Too many deletions at once ({c} deletions, limit {l}); syncing this folder is paused."
                ),
                _ => "Too many deletions at once; syncing this folder is paused.".to_string(),
            },
            (Self::Turkish, "mass_deletion") => match (count, limit) {
                (Some(c), Some(l)) => format!(
                    "Tek seferde çok fazla silme ({c} silme, sınır {l}); bu klasörün eşitlemesi durduruldu."
                ),
                _ => "Tek seferde çok fazla silme; bu klasörün eşitlemesi durduruldu.".to_string(),
            },
            (Self::English, _) => "This item could not be synced.".to_string(),
            (Self::Turkish, _) => "Bu öğe eşitlenemedi.".to_string(),
        }
    }

    pub fn sync_problem_advice(&self, code: &str) -> Option<&'static str> {
        match (self, code) {
            (Self::English, "read_error") => {
                Some("Check the permissions or close the program using this file.")
            }
            (Self::Turkish, "read_error") => {
                Some("İzinleri kontrol edin veya bu dosyayı kullanan programı kapatın.")
            }
            (Self::English, "write_error") => {
                Some("Check the permissions or close the program using this file.")
            }
            (Self::Turkish, "write_error") => {
                Some("İzinleri kontrol edin veya bu dosyayı kullanan programı kapatın.")
            }
            (Self::English, "type_conflict") => Some("Rename one of the two."),
            (Self::Turkish, "type_conflict") => Some("İkisinden birini yeniden adlandırın."),
            (Self::English, "no_space") => Some("Free up disk space on this computer."),
            (Self::Turkish, "no_space") => Some("Bu bilgisayarda disk alanı açın."),
            (Self::English, "too_large") => Some("Move this file out of the synced folder."),
            (Self::Turkish, "too_large") => {
                Some("Bu dosyayı eşitlenen klasörün dışına taşıyın.")
            }
            (Self::English, "disk_missing") => Some("Connect the disk."),
            (Self::Turkish, "disk_missing") => Some("Diski bağlayın."),
            (Self::English, "folder_missing") => {
                Some("Connect the disk, restore the folder, or remove it from the sync list.")
            }
            (Self::Turkish, "folder_missing") => {
                Some("Diski bağlayın, klasörü geri yükleyin veya eşitleme listesinden çıkarın.")
            }
            (Self::English, "unreadable_names") => {
                Some("Make sure the correct vault is unlocked and encrypted files were not renamed.")
            }
            (Self::Turkish, "unreadable_names") => {
                Some("Doğru kasanın açık olduğundan ve şifreli dosyaların adlarının değiştirilmediğinden emin olun.")
            }
            (Self::English, "upload_failing") => {
                Some("Check your connection and available cloud storage.")
            }
            (Self::Turkish, "upload_failing") => {
                Some("Bağlantınızı ve bulut depolama alanınızı kontrol edin.")
            }
            (Self::English, "mass_deletion") => {
                Some("Review the deleted files and check the deletion limit in Settings.")
            }
            (Self::Turkish, "mass_deletion") => {
                Some("Silinen dosyaları kontrol edin ve Ayarlar'daki silme sınırına bakın.")
            }
            _ => None,
        }
    }

    pub fn sync_skipped_badge(&self, code: &str) -> &'static str {
        match (self, code) {
            (Self::English, "temporary_name") => "Temporary",
            (Self::Turkish, "temporary_name") => "Geçici",
            (Self::English, "symlink") => "Symbolic link",
            (Self::Turkish, "symlink") => "Sembolik bağ",
            (Self::English, "special_file") => "Special file",
            (Self::Turkish, "special_file") => "Özel dosya",
            (Self::English, "invalid_name") => "Invalid name",
            (Self::Turkish, "invalid_name") => "Geçersiz ad",
            (Self::English, _) => "Skipped",
            (Self::Turkish, _) => "Atlandı",
        }
    }

    pub fn sync_skipped_reason(&self, code: &str) -> &'static str {
        match (self, code) {
            (Self::English, "temporary_name") => {
                "Skipped because its name marks it as a temporary file."
            }
            (Self::Turkish, "temporary_name") => {
                "Geçici dosya olarak adlandırıldığı için eşitlenmez."
            }
            (Self::English, "symlink") => {
                "Shortcut pointing to another file (symbolic link); not synced."
            }
            (Self::Turkish, "symlink") => {
                "Başka bir dosyaya işaret eden kısayol (sembolik bağ); eşitlenmez."
            }
            (Self::English, "special_file") => {
                "System item that is not a regular file (such as a pipe, socket, or device); not synced."
            }
            (Self::Turkish, "special_file") => {
                "Normal bir dosya olmayan sistem öğesi (ör. aygıt veya soket); eşitlenmez."
            }
            (Self::English, "invalid_name") => {
                "File name uses unsupported characters; rename it to sync."
            }
            (Self::Turkish, "invalid_name") => {
                "Dosya adı desteklenmeyen karakterler içeriyor; yeniden adlandırılmadıkça eşitlenmez."
            }
            (Self::English, _) => "Not synced.",
            (Self::Turkish, _) => "Eşitlenmiyor.",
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
                } else if let Some((version, _)) = clean
                    .split_once("rclone ")
                    .and_then(|(_, rest)| rest.split_once(" is too old, AkSync needs "))
                {
                    format!("Kurulu rclone sürümü ({version}) çok eski. AkSync için 1.68 veya daha yenisi gerekir; rclone'u güncelleyin.")
                } else if clean.starts_with("Mount at ") && clean.contains(" timed out after ") {
                    "Kasa zamanında açılamadı. Yeniden deneniyor.".to_string()
                } else if clean.contains("vault folder is missing in the cloud") {
                    "Kasa klasörü bulutta yok; büyük olasılıkla orada silindi, taşındı veya adı değiştirildi. Bu bilgisayarda hiçbir şey değiştirilmedi. Devam etmek için klasörü geri getirin.".to_string()
                } else if clean.contains("Invalid master password") {
                    "Geçersiz ana şifre. Lütfen şifrenizi kontrol edin.".to_string()
                } else if clean.starts_with("Invalid excluded name ") {
                    "Eşitleme dışındaki adlardan biri geçersiz. Yol değil, yalnızca ad yazın."
                        .to_string()
                } else if clean.starts_with("Too many excluded names") {
                    "Eşitleme dışında en fazla 100 ad olabilir.".to_string()
                } else if clean.contains("Invalid recovery key") {
                    "Geçersiz kurtarma anahtarı.".to_string()
                } else if clean.contains("Invalid current master password") {
                    "Mevcut ana şifre hatalı.".to_string()
                } else if clean.contains("Daemon IPC request timed out") {
                    "Arka plan hizmeti zamanında yanıt vermedi.".to_string()
                } else if clean.contains("Daemon offline")
                    || clean.contains("Failed to contact daemon")
                    || clean.contains("socket")
                {
                    "Arka plan hizmeti çalışmıyor; bağlantı kurulamadı.".to_string()
                } else if clean.contains("Vault is not initialized") {
                    "Kasa henüz başlatılmamış.".to_string()
                } else if clean.contains("belong to no known vault") {
                    "Bu isimdeki bulut klasöründe zaten bilinmeyen dosyalar var. Lütfen farklı bir kasa adı seçin."
                        .to_string()
                } else if clean.contains("already contains a different vault") {
                    "Yeni depolamada aynı isimde farklı bir kasa var; sağlayıcı değiştirilmedi."
                        .to_string()
                } else if let Some((count, _)) =
                    clean.split_once(" files are not uploaded to the current storage yet")
                {
                    format!("{count} dosya şu anki depolamaya henüz yüklenmedi. Yükleme bitene kadar bekleyin veya bu dosyaları kasanın dışına taşıyın, sonra yeniden deneyin.")
                } else if clean.contains("The vault could not be stopped") {
                    "Kasa durdurulamadığı için depolama değiştirilmedi. Lütfen yeniden deneyin."
                        .to_string()
                } else if let Some((_, detail)) =
                    clean.split_once("Failed to upload the vault identity: ")
                {
                    format!("Kasanın kimlik dosyası yeni depolamaya yüklenemedi: {detail}")
                } else if let Some((_, detail)) =
                    clean.split_once("Could not check for files that are not uploaded: ")
                {
                    format!("Yüklenmemiş dosya olup olmadığı denetlenemedi: {detail}")
                } else if let Some((_, detail)) =
                    clean.split_once("Could not set aside the uploads of an earlier vault: ")
                {
                    format!("Önceki bir kasadan kalan yüklemeler kenara alınamadı: {detail}")
                } else if let Some((_, detail)) =
                    clean.split_once("Could not check cloud storage for an existing vault: ")
                {
                    format!("Bulutta mevcut kasa olup olmadığı denetlenemedi: {detail}")
                } else if let Some((_, detail)) =
                    clean.split_once("Could not list the vaults in cloud storage: ")
                {
                    format!("Buluttaki kasalar listelenemedi: {detail}")
                } else if clean.contains("could not be removed from the trash") {
                    "Çöp kutusundaki bazı dosyalar silinemedi. Lütfen yeniden deneyin.".to_string()
                } else if clean.contains("encrypted with a configuration password") {
                    "rclone.conf bir yapılandırma parolasıyla şifrelenmiş; AkSync bunu desteklemiyor."
                        .to_string()
                } else if clean.contains("exited unexpectedly")
                    || clean.contains("exited prematurely")
                {
                    "Kasa bağlantısı kesildi; otomatik olarak yeniden bağlanılıyor.".to_string()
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
                } else if let Some(name) = clean
                    .strip_prefix("Custom sync folder '")
                    .and_then(|s| s.strip_suffix("' not found"))
                {
                    format!("'{name}' özel eşitleme klasörü bulunamadı.")
                } else if let Some(name) = clean
                    .strip_prefix("Unknown sync folder '")
                    .and_then(|s| s.strip_suffix('\''))
                {
                    format!("Bilinmeyen eşitleme klasörü: '{name}'.")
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
                } else if clean == "auto_unlock_vault_locked" {
                    "Bu ayarı açmak için kasa açık olmalıdır.".to_string()
                } else if clean == "auto_unlock_no_vault_id" {
                    "Bu kasa için otomatik açma desteklenmiyor.".to_string()
                } else if clean == "auto_unlock_wrap_failed" {
                    "Kasa anahtarı anahtar deposu için sarılamadı.".to_string()
                } else if clean == "auto_unlock_config_save_failed" {
                    "Yapılandırma dosyası kaydedilemedi.".to_string()
                } else if clean == "auto_unlock_vault_changed" {
                    "İşlem sırasında kasa değişti. Lütfen yeniden deneyin.".to_string()
                } else if clean == "auto_unlock_verify_failed" {
                    "Anahtar deposuna yazılan anahtar doğrulanamadı; geri alındı.".to_string()
                } else if clean == "auto_unlock_off_delete_failed" {
                    "Ayar kapatıldı ancak anahtar deposundaki kayıt silinemedi.".to_string()
                } else if clean == "key_store_unavailable" {
                    "Masaüstünün anahtar deposuna ulaşılamadı.".to_string()
                } else if clean == "key_store_locked" {
                    "Masaüstünün anahtar deposu kilitli.".to_string()
                } else if clean == "key_store_prompt_dismissed" {
                    "Anahtar deposu istemi iptal edildi.".to_string()
                } else if clean == "key_store_timeout" {
                    "Masaüstünün anahtar deposu zaman aşımına uğradı.".to_string()
                } else if clean == "key_store_invalid_data" {
                    "Anahtar deposundaki veri okunamadı.".to_string()
                } else if clean == "key_store_failed" {
                    "Masaüstünün anahtar deposuyla iletişim kurulamadı.".to_string()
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
                } else if clean.contains("Daemon IPC request timed out") {
                    "The background service did not respond in time.".to_string()
                } else if clean.contains("Daemon offline")
                    || clean.contains("Failed to contact daemon")
                    || clean.contains("socket")
                {
                    "The background service is not running; could not connect.".to_string()
                } else if clean == "auto_unlock_vault_locked" {
                    "The vault must be unlocked to turn this on.".to_string()
                } else if clean == "auto_unlock_no_vault_id" {
                    "Automatic unlock is not supported for this vault.".to_string()
                } else if clean == "auto_unlock_wrap_failed" {
                    "Could not protect the vault key for the key store.".to_string()
                } else if clean == "auto_unlock_config_save_failed" {
                    "Could not save the configuration file.".to_string()
                } else if clean == "auto_unlock_vault_changed" {
                    "The vault changed while saving. Please try again.".to_string()
                } else if clean == "auto_unlock_verify_failed" {
                    "Could not verify the key written to the desktop key store; reverted."
                        .to_string()
                } else if clean == "auto_unlock_off_delete_failed" {
                    "Turned off, but the entry could not be deleted from the desktop key store."
                        .to_string()
                } else if clean == "key_store_unavailable" {
                    "The desktop key store is not available.".to_string()
                } else if clean == "key_store_locked" {
                    "The desktop key store is locked.".to_string()
                } else if clean == "key_store_prompt_dismissed" {
                    "The desktop key store prompt was dismissed.".to_string()
                } else if clean == "key_store_timeout" {
                    "The desktop key store timed out.".to_string()
                } else if clean == "key_store_invalid_data" {
                    "The key store entry could not be read.".to_string()
                } else if clean == "key_store_failed" {
                    "Could not communicate with the desktop key store.".to_string()
                } else {
                    clean.to_string()
                }
            }
        }
    }
}
