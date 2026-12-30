//! 签名口令安全存储抽象（系统钥匙串 + 平台降级 + 测试内存实现）。
//!
//! macOS 使用传统登录钥匙串（`DefaultFileKeychain`），避免当前
//! ad-hoc 签名 `.app` 因缺少 provisioning profile / entitlement 在
//! Data Protection Keychain 上触发 `-34018`（`errSecMissingEntitlement`）。
//! 非 macOS 平台返回 [`SecretError::Unsupported`]，由界面优雅降级为
//! 仅会话内存输入，确保 Linux CI 无需额外系统依赖即可编译。

use std::fmt;

use crate::backend;

/// macOS 钥匙串与跨平台存储统一的 `service` 标识。
/// 非 macOS 构建走降级实现不引用此常量，仅为跨平台命名一致保留。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const KEYCHAIN_SERVICE: &str = "io.github.donglua.android-shield.signing";

/// 单个签名档案对应的两个独立口令槽位。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecretSlot {
    /// 密钥库口令（JKS / PKCS#12）。
    KeystorePass,
    /// 私钥口令（独立私钥口令或 PEM 加密私钥口令）。
    KeyPass,
}

impl SecretSlot {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::KeystorePass => "ks",
            Self::KeyPass => "key",
        }
    }

    pub fn account(self, profile_id: &str) -> String {
        format!("{profile_id}:{}", self.suffix())
    }
}

/// 退出作用域时自动清零口令字节，避免未执行闭包路径残留明文。
pub struct SecretBuf(pub Vec<u8>);

impl SecretBuf {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        backend::secure_zero(&mut self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// 当前平台或运行环境不支持系统钥匙串持久化。
    /// macOS 非测试构建走真实钥匙串不构造此变体。
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Unsupported(String),
    /// 底层系统钥匙串拒绝访问、被取消或发生 I/O 错误。
    /// 非 macOS 降级实现不构造此变体，仅分类匹配引用。
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Backend(String),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(msg) => write!(f, "{msg}"),
            Self::Backend(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SecretError {}

/// 可注入、可 mock 的口令存储接口。
pub trait SecretStore: Send + Sync {
    /// 按 `account` 读取口令；条目不存在返回 `Ok(None)`。
    fn get(&self, account: &str) -> Result<Option<SecretBuf>, SecretError>;

    /// 写入或覆盖 `account` 对应的口令。
    fn set(&self, account: &str, secret: &[u8]) -> Result<(), SecretError>;

    /// 删除 `account` 对应的口令；条目不存在时视作幂等成功。
    fn delete(&self, account: &str) -> Result<(), SecretError>;

    /// 是否为真实持久化钥匙串（非占位降级实现）。
    fn is_supported(&self) -> bool {
        true
    }
}

/// 构造当前平台默认的口令存储实现。
pub fn default_secret_store() -> std::sync::Arc<dyn SecretStore> {
    #[cfg(target_os = "macos")]
    {
        std::sync::Arc::new(MacKeychainStore::new(KEYCHAIN_SERVICE))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::sync::Arc::new(UnavailableSecretStore)
    }
}

/// 非 macOS 平台 MVP 降级实现：返回显式不支持错误，界面仅使用会话内存。
#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Debug, Default)]
pub struct UnavailableSecretStore;

impl SecretStore for UnavailableSecretStore {
    fn get(&self, _account: &str) -> Result<Option<SecretBuf>, SecretError> {
        Ok(None)
    }

    fn set(&self, _account: &str, _secret: &[u8]) -> Result<(), SecretError> {
        Err(SecretError::Unsupported(
            "当前平台暂不支持系统钥匙串，口令仅在当前会话内存中有效".into(),
        ))
    }

    fn delete(&self, _account: &str) -> Result<(), SecretError> {
        Ok(())
    }

    fn is_supported(&self) -> bool {
        false
    }
}

/// macOS 传统登录钥匙串实现（不调用 `use_protected_keychain`，
/// 即不走 Data Protection Keychain，避免 ad-hoc 签名缺 entitlement）。
///
/// 安全属性：
/// - `service = "io.github.donglua.android-shield.signing"`
/// - `account = "{profile_id}:ks"` / `"{profile_id}:key"`
/// - 读写删均显式 `set_access_synchronized(Some(false))`，条目只进
///   本机非同步存储，不随 iCloud 钥匙串同步。
/// - `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` 无法经
///   `PasswordOptions` 高层 API 设置，MVP 靠传统登录钥匙串默认
///   访问控制（登录会话解锁 + 条目 ACL 授权提示）；硬保证需降到
///   SecItem FFI，待 Developer ID 签名后再评估。
#[cfg(target_os = "macos")]
pub struct MacKeychainStore {
    service: String,
}

#[cfg(target_os = "macos")]
impl MacKeychainStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn is_item_not_found(err: &security_framework::base::Error) -> bool {
        // OSStatus `errSecItemNotFound` = -25300。
        err.code() == -25300
    }
    fn options(&self, account: &str) -> security_framework::passwords::PasswordOptions {
        let mut opts = security_framework::passwords::PasswordOptions::new_generic_password(
            &self.service,
            account,
        );
        // 只碰本机非同步存储：写不进 iCloud，读删也不误伤同步条目。
        opts.set_access_synchronized(Some(false));
        opts
    }
}

#[cfg(target_os = "macos")]
impl SecretStore for MacKeychainStore {
    fn get(&self, account: &str) -> Result<Option<SecretBuf>, SecretError> {
        use security_framework::passwords::generic_password;

        match generic_password(self.options(account)) {
            Ok(bytes) => Ok(Some(SecretBuf::new(bytes))),
            Err(err) if Self::is_item_not_found(&err) => Ok(None),
            Err(err) => Err(SecretError::Backend(format!("读取系统钥匙串失败: {err}"))),
        }
    }

    fn set(&self, account: &str, secret: &[u8]) -> Result<(), SecretError> {
        use security_framework::passwords::set_generic_password_options;

        // set_generic_password_options 对既有条目做更新、无条目则新建，
        // 无需先删（先删后写失败会把旧口令一起丢掉）。
        set_generic_password_options(secret, self.options(account))
            .map_err(|err| SecretError::Backend(format!("写入系统钥匙串失败: {err}")))
    }

    fn delete(&self, account: &str) -> Result<(), SecretError> {
        use security_framework::passwords::delete_generic_password_options;

        match delete_generic_password_options(self.options(account)) {
            Ok(()) => Ok(()),
            Err(err) if Self::is_item_not_found(&err) => Ok(()),
            Err(err) => Err(SecretError::Backend(format!("删除系统钥匙串失败: {err}"))),
        }
    }
}

/// 内存 Mock 实现，用于单元测试（含 CRUD、幂等删除与故障注入）。
#[cfg(test)]
#[derive(Default)]
pub struct MemorySecretStore {
    items: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    fail_set: std::sync::Mutex<Option<SecretError>>,
    supported: bool,
}

#[cfg(test)]
impl MemorySecretStore {
    pub fn new() -> Self {
        Self {
            items: std::sync::Mutex::new(std::collections::HashMap::new()),
            fail_set: std::sync::Mutex::new(None),
            supported: true,
        }
    }

    pub fn set_next_write_error(&self, err: Option<SecretError>) {
        *self.fail_set.lock().unwrap() = err;
    }
}

#[cfg(test)]
impl SecretStore for MemorySecretStore {
    fn get(&self, account: &str) -> Result<Option<SecretBuf>, SecretError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .map(SecretBuf::new))
    }

    fn set(&self, account: &str, secret: &[u8]) -> Result<(), SecretError> {
        if let Some(err) = self.fail_set.lock().unwrap().take() {
            return Err(err);
        }
        self.items
            .lock()
            .unwrap()
            .insert(account.to_string(), secret.to_vec());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), SecretError> {
        if let Some(mut old) = self.items.lock().unwrap().remove(account) {
            backend::secure_zero(&mut old);
        }
        Ok(())
    }

    fn is_supported(&self) -> bool {
        self.supported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_crud_and_idempotent_delete() {
        let store = MemorySecretStore::new();
        let ks_acct = SecretSlot::KeystorePass.account("p1");
        let key_acct = SecretSlot::KeyPass.account("p1");
        assert_eq!(ks_acct, "p1:ks");
        assert_eq!(key_acct, "p1:key");
        assert!(store.get(&ks_acct).unwrap().is_none());
        assert!(store.get(&ks_acct).unwrap().is_none());

        store.set(&ks_acct, b"s3cr3t").unwrap();
        assert!(store.get(&ks_acct).unwrap().is_some());
        assert_eq!(store.get(&ks_acct).unwrap().unwrap().as_slice(), b"s3cr3t");

        // 覆盖写入。
        store.set(&ks_acct, b"updated").unwrap();
        assert_eq!(store.get(&ks_acct).unwrap().unwrap().as_slice(), b"updated");

        // 删除及重复删除均幂等成功。
        store.delete(&ks_acct).unwrap();
        assert!(store.get(&ks_acct).unwrap().is_none());
        store.delete(&ks_acct).unwrap();
        store.delete(&key_acct).unwrap();
    }

    #[test]
    fn unavailable_store_degrades_gracefully() {
        let store = UnavailableSecretStore;
        assert!(!store.is_supported());
        assert!(store.get("p1:ks").unwrap().is_none());
        assert!(store.get("p1:ks").unwrap().is_none());
        assert!(matches!(
            store.set("p1:ks", b"pw"),
            Err(SecretError::Unsupported(_))
        ));
        store.delete("p1:ks").unwrap();
    }
}
