#![forbid(unsafe_code)]
//! SigmaOS-age — comprehensive age encryption component.
//!
//! Provides age encryption functionality for file and data encryption,
//! including key generation, encryption, decryption, and recipient management.

use std::collections::HashMap;

pub mod crypto;

/// Age key type
#[derive(Debug, Clone, PartialEq)]
pub enum AgeKeyType {
    /// X25519 key pair
    X25519,
    /// SSH key
    SSH,
    /// Scrypt recipient
    Scrypt,
    /// Plugin recipient
    Plugin,
}

/// Age recipient
#[derive(Debug, Clone)]
pub struct AgeRecipient {
    /// Recipient ID
    pub id: String,
    /// Recipient type
    pub recipient_type: AgeKeyType,
    /// Recipient public key
    pub public_key: String,
    /// Recipient name
    pub name: String,
    /// Recipient description
    pub description: String,
    /// Created timestamp
    pub created_at: u64,
}

/// Age identity (private key)
#[derive(Debug, Clone)]
pub struct AgeIdentity {
    /// Identity ID
    pub id: String,
    /// Identity type
    pub identity_type: AgeKeyType,
    /// Identity private key
    pub private_key: String,
    /// Identity public key
    pub public_key: String,
    /// Identity name
    pub name: String,
    /// Identity description
    pub description: String,
    /// Created timestamp
    pub created_at: u64,
    /// Last used timestamp
    pub last_used: Option<u64>,
}

/// Encrypted file
#[derive(Debug, Clone)]
pub struct EncryptedFile {
    /// File ID
    pub id: String,
    /// Original filename
    pub original_filename: String,
    /// Encrypted filename
    pub encrypted_filename: String,
    /// File size
    pub size: u64,
    /// Encryption timestamp
    pub encrypted_at: u64,
    /// Recipients
    pub recipients: Vec<String>,
    /// Encryption algorithm
    pub algorithm: String,
    /// Checksum (SHA-256 of the sealed blob)
    pub checksum: String,
    /// Sealed ciphertext blob (`MAGIC || ephemeral || nonce || ct`)
    pub blob: Vec<u8>,
    /// Per-recipient key-wrap stanzas
    pub stanzas: Vec<crypto::Stanza>,
}

/// Encryption statistics
#[derive(Debug, Clone, Default)]
pub struct EncryptionStatistics {
    /// Total files encrypted
    pub total_encrypted: u64,
    /// Total files decrypted
    pub total_decrypted: u64,
    /// Total bytes encrypted
    pub total_bytes_encrypted: u64,
    /// Total bytes decrypted
    pub total_bytes_decrypted: u64,
    /// Total recipients
    pub total_recipients: u64,
    /// Total identities
    pub total_identities: u64,
    /// Last encryption timestamp
    pub last_encryption: u64,
    /// Last decryption timestamp
    pub last_decryption: u64,
}

/// Age encryption service
#[derive(Debug, Clone, Default)]
pub struct AgeEncryptionService {
    /// Recipients
    pub recipients: HashMap<String, AgeRecipient>,
    /// Identities
    pub identities: HashMap<String, AgeIdentity>,
    /// Encrypted files
    pub encrypted_files: HashMap<String, EncryptedFile>,
    /// Statistics
    pub stats: EncryptionStatistics,
}

impl AgeEncryptionService {
    /// Create new age encryption service
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize with a freshly generated default identity.
    /// The private key is a real random X25519 scalar — it is shown once
    /// via [`Self::default_identity_secret`] and should be stored by the
    /// caller; it is not recoverable afterwards.
    pub fn initialize(&mut self) {
        let kp = crypto::generate_keypair();
        let public_key = crypto::encode_public(&kp.public);
        let identity = AgeIdentity {
            id: "default".into(),
            identity_type: AgeKeyType::X25519,
            private_key: crypto::encode_secret(&kp.secret),
            public_key: public_key.clone(),
            name: "Default Identity".into(),
            description: "Default age identity".into(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            last_used: None,
        };

        self.identities.insert(identity.id.clone(), identity);
        self.stats.total_identities += 1;

        // Add corresponding recipient
        let recipient = AgeRecipient {
            id: "default".into(),
            recipient_type: AgeKeyType::X25519,
            public_key,
            name: "Default Recipient".into(),
            description: "Default age recipient".into(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };

        self.recipients.insert(recipient.id.clone(), recipient);
        self.stats.total_recipients += 1;
    }

    /// Generate a new real X25519 key pair.
    /// Returns `(AGE-SECRET-KEY-1..., age1...)`.
    pub fn generate_x25519_keypair(&self) -> (String, String) {
        let kp = crypto::generate_keypair();
        (
            crypto::encode_secret(&kp.secret),
            crypto::encode_public(&kp.public),
        )
    }

    /// Add recipient
    pub fn add_recipient(&mut self, recipient: AgeRecipient) -> String {
        let id = recipient.id.clone();
        self.recipients.insert(id.clone(), recipient);
        self.stats.total_recipients += 1;
        id
    }

    /// Remove recipient
    pub fn remove_recipient(&mut self, recipient_id: &str) -> bool {
        if self.recipients.remove(recipient_id).is_some() {
            self.stats.total_recipients = self.stats.total_recipients.saturating_sub(1);
            return true;
        }
        false
    }

    /// Get recipient
    pub fn get_recipient(&self, recipient_id: &str) -> Option<&AgeRecipient> {
        self.recipients.get(recipient_id)
    }

    /// Get all recipients
    pub fn get_all_recipients(&self) -> Vec<&AgeRecipient> {
        self.recipients.values().collect()
    }

    /// Add identity
    pub fn add_identity(&mut self, identity: AgeIdentity) -> String {
        let id = identity.id.clone();
        self.identities.insert(id.clone(), identity);
        self.stats.total_identities += 1;
        id
    }

    /// Remove identity
    pub fn remove_identity(&mut self, identity_id: &str) -> bool {
        if self.identities.remove(identity_id).is_some() {
            self.stats.total_identities = self.stats.total_identities.saturating_sub(1);
            return true;
        }
        false
    }

    /// Get identity
    pub fn get_identity(&self, identity_id: &str) -> Option<&AgeIdentity> {
        self.identities.get(identity_id)
    }

    /// Return the default identity's secret key for one-time display/backup.
    /// Callers should persist it out-of-band; it is not stored elsewhere.
    pub fn default_identity_secret(&self) -> Option<&str> {
        self.identities
            .get("default")
            .map(|i| i.private_key.as_str())
    }

    /// Get identity mutably
    pub fn get_identity_mut(&mut self, identity_id: &str) -> Option<&mut AgeIdentity> {
        self.identities.get_mut(identity_id)
    }

    /// Get all identities
    pub fn get_all_identities(&self) -> Vec<&AgeIdentity> {
        self.identities.values().collect()
    }

    /// Encrypt file
    pub fn encrypt_file(
        &mut self,
        original_filename: String,
        data: Vec<u8>,
        recipient_ids: Vec<String>,
    ) -> Result<String, String> {
        let file_id = format!("enc-{}", self.stats.total_encrypted + 1);
        let encrypted_filename = format!("{}.age", original_filename);

        // Resolve recipient public keys; only X25519 is supported.
        let mut pubs = Vec::with_capacity(recipient_ids.len());
        for rid in &recipient_ids {
            let r = self
                .recipients
                .get(rid)
                .ok_or_else(|| format!("Recipient {} not found", rid))?;
            if r.recipient_type != AgeKeyType::X25519 {
                return Err(format!("Recipient {} is not X25519", rid));
            }
            pubs.push(r.public_key.clone());
        }

        let sealed = crypto::seal(&pubs, &data).map_err(|e| format!("seal failed: {e}"))?;
        let blob = sealed.blob;

        let encrypted_file = EncryptedFile {
            id: file_id.clone(),
            original_filename,
            encrypted_filename,
            size: blob.len() as u64,
            encrypted_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            recipients: recipient_ids,
            algorithm: "sigmaos-age-v1".into(),
            checksum: crypto::sha256_hex(&blob),
            blob,
            stanzas: sealed.stanzas,
        };

        let encrypted_at = encrypted_file.encrypted_at;
        let enc_size = encrypted_file.size;
        self.encrypted_files.insert(file_id.clone(), encrypted_file);

        // Update statistics
        self.stats.total_encrypted += 1;
        self.stats.total_bytes_encrypted += enc_size;
        self.stats.last_encryption = encrypted_at;

        Ok(file_id)
    }

    /// Decrypt file
    pub fn decrypt_file(&mut self, file_id: &str, identity_id: &str) -> Result<Vec<u8>, String> {
        // Validate file exists
        let encrypted_file = self
            .encrypted_files
            .get(file_id)
            .ok_or_else(|| format!("Encrypted file {} not found", file_id))?;

        // Validate identity exists, is X25519, and is a recipient.
        let identity = self
            .identities
            .get(identity_id)
            .ok_or_else(|| format!("Identity {} not found", identity_id))?;
        if identity.identity_type != AgeKeyType::X25519 {
            return Err("Identity is not X25519".into());
        }
        if !encrypted_file.recipients.contains(&identity_id.to_string()) {
            return Err("Identity does not have access to this file".into());
        }

        // Verify blob integrity before decrypting.
        if crypto::sha256_hex(&encrypted_file.blob) != encrypted_file.checksum {
            return Err("Checksum mismatch — blob corrupted".into());
        }

        let sealed = crypto::Sealed {
            blob: encrypted_file.blob.clone(),
            stanzas: encrypted_file.stanzas.clone(),
        };
        let decrypted_data = crypto::open(&identity.private_key, &sealed)
            .map_err(|e| format!("decrypt failed: {e}"))?;

        // Update identity last used
        if let Some(identity) = self.identities.get_mut(identity_id) {
            identity.last_used = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }

        // Update statistics
        self.stats.total_decrypted += 1;
        self.stats.total_bytes_decrypted += decrypted_data.len() as u64;
        self.stats.last_decryption = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(decrypted_data)
    }

    /// Get encrypted file
    pub fn get_encrypted_file(&self, file_id: &str) -> Option<&EncryptedFile> {
        self.encrypted_files.get(file_id)
    }

    /// Get all encrypted files
    pub fn get_all_encrypted_files(&self) -> Vec<&EncryptedFile> {
        self.encrypted_files.values().collect()
    }

    /// Get encrypted files by recipient
    pub fn get_encrypted_files_by_recipient(&self, recipient_id: &str) -> Vec<&EncryptedFile> {
        self.encrypted_files
            .values()
            .filter(|f| f.recipients.contains(&recipient_id.to_string()))
            .collect()
    }

    /// Delete encrypted file
    pub fn delete_encrypted_file(&mut self, file_id: &str) -> bool {
        if self.encrypted_files.remove(file_id).is_some() {
            return true;
        }
        false
    }

    /// Search encrypted files
    pub fn search_encrypted_files(&self, query: &str) -> Vec<&EncryptedFile> {
        let query_lower = query.to_lowercase();
        self.encrypted_files
            .values()
            .filter(|f| {
                f.original_filename.to_lowercase().contains(&query_lower)
                    || f.encrypted_filename.to_lowercase().contains(&query_lower)
            })
            .collect()
    }

    /// Get encryption statistics
    pub fn get_statistics(&self) -> &EncryptionStatistics {
        &self.stats
    }

    /// Export encryption data
    pub fn export_data(&self) -> EncryptionExport {
        EncryptionExport {
            recipients: self.recipients.values().cloned().collect(),
            identities: self.identities.values().cloned().collect(),
            encrypted_files: self.encrypted_files.values().cloned().collect(),
        }
    }

    /// Import encryption data
    pub fn import_data(&mut self, export: EncryptionExport) {
        for recipient in export.recipients {
            self.recipients.insert(recipient.id.clone(), recipient);
        }

        for identity in export.identities {
            self.identities.insert(identity.id.clone(), identity);
        }

        for file in export.encrypted_files {
            self.encrypted_files.insert(file.id.clone(), file);
        }

        // Recalculate statistics
        self.stats.total_recipients = self.recipients.len() as u64;
        self.stats.total_identities = self.identities.len() as u64;
        self.stats.total_encrypted = self.encrypted_files.len() as u64;
        self.stats.total_bytes_encrypted = self.encrypted_files.values().map(|f| f.size).sum();
    }
}

/// Encryption export data
#[derive(Debug, Clone)]
pub struct EncryptionExport {
    /// Recipients
    pub recipients: Vec<AgeRecipient>,
    /// Identities
    pub identities: Vec<AgeIdentity>,
    /// Encrypted files
    pub encrypted_files: Vec<EncryptedFile>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_age_key_type() {
        let types = [
            AgeKeyType::X25519,
            AgeKeyType::SSH,
            AgeKeyType::Scrypt,
            AgeKeyType::Plugin,
        ];
        assert_eq!(types.len(), 4);
    }

    #[test]
    fn test_service_creation() {
        let service = AgeEncryptionService::new();
        assert_eq!(service.get_statistics().total_recipients, 0);
        assert_eq!(service.get_statistics().total_identities, 0);
    }

    #[test]
    fn test_initialize() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        assert!(service.get_statistics().total_identities > 0);
        assert!(service.get_statistics().total_recipients > 0);
        assert!(service.get_identity("default").is_some());
        assert!(service.get_recipient("default").is_some());
    }

    #[test]
    fn test_generate_keypair() {
        let service = AgeEncryptionService::new();
        let (private_key, public_key) = service.generate_x25519_keypair();

        assert!(private_key.starts_with("AGE-SECRET-KEY-1"));
        assert!(public_key.starts_with("age1"));
    }

    #[test]
    fn test_add_recipient() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let recipient = AgeRecipient {
            id: "test".into(),
            recipient_type: AgeKeyType::X25519,
            public_key: "age1test".into(),
            name: "Test Recipient".into(),
            description: "Test recipient".into(),
            created_at: 1234567890,
        };

        service.add_recipient(recipient);
        assert!(service.get_recipient("test").is_some());
        assert_eq!(service.get_statistics().total_recipients, 2);
    }

    #[test]
    fn test_add_identity() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let identity = AgeIdentity {
            id: "test".into(),
            identity_type: AgeKeyType::X25519,
            private_key: "AGE-SECRET-KEY-1test".into(),
            public_key: "age1test".into(),
            name: "Test Identity".into(),
            description: "Test identity".into(),
            created_at: 1234567890,
            last_used: None,
        };

        service.add_identity(identity);
        assert!(service.get_identity("test").is_some());
        assert_eq!(service.get_statistics().total_identities, 2);
    }

    #[test]
    fn test_encrypt_file() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        let result = service.encrypt_file("test.txt".into(), data, vec!["default".into()]);

        assert!(result.is_ok());
        let file_id = result.unwrap();
        assert!(service.get_encrypted_file(&file_id).is_some());
        assert_eq!(service.get_statistics().total_encrypted, 1);
    }

    #[test]
    fn test_encrypt_file_invalid_recipient() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        let result = service.encrypt_file("test.txt".into(), data, vec!["invalid".into()]);

        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_file() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        let file_id = service
            .encrypt_file("test.txt".into(), data, vec!["default".into()])
            .unwrap();

        let result = service.decrypt_file(&file_id, "default");

        assert!(result.is_ok());
        let decrypted = result.unwrap();
        assert!(!decrypted.is_empty());
        assert_eq!(service.get_statistics().total_decrypted, 1);
    }

    #[test]
    fn test_decrypt_file_invalid_identity() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        let file_id = service
            .encrypt_file("test.txt".into(), data, vec!["default".into()])
            .unwrap();

        let result = service.decrypt_file(&file_id, "invalid");

        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_file_no_access() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        // Add another identity
        let identity2 = AgeIdentity {
            id: "identity2".into(),
            identity_type: AgeKeyType::X25519,
            private_key: "AGE-SECRET-KEY-1test2".into(),
            public_key: "age1test2".into(),
            name: "Test Identity 2".into(),
            description: "Test identity 2".into(),
            created_at: 1234567890,
            last_used: None,
        };
        service.add_identity(identity2);

        let data = b"Hello, World!".to_vec();
        let file_id = service
            .encrypt_file("test.txt".into(), data, vec!["default".into()])
            .unwrap();

        let result = service.decrypt_file(&file_id, "identity2");

        assert!(result.is_err());
    }

    #[test]
    fn test_get_encrypted_files_by_recipient() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        service
            .encrypt_file("test1.txt".into(), data.clone(), vec!["default".into()])
            .unwrap();
        service
            .encrypt_file("test2.txt".into(), data, vec!["default".into()])
            .unwrap();

        let files = service.get_encrypted_files_by_recipient("default");
        assert_eq!(files.len(), 2);
    }

    #[test]
    fn test_search_encrypted_files() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        service
            .encrypt_file("test_file.txt".into(), data.clone(), vec!["default".into()])
            .unwrap();
        service
            .encrypt_file("document.pdf".into(), data, vec!["default".into()])
            .unwrap();

        let results = service.search_encrypted_files("test");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].original_filename, "test_file.txt");
    }

    #[test]
    fn test_delete_encrypted_file() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        let file_id = service
            .encrypt_file("test.txt".into(), data, vec!["default".into()])
            .unwrap();

        assert!(service.delete_encrypted_file(&file_id));
        assert!(service.get_encrypted_file(&file_id).is_none());
    }

    #[test]
    fn test_export_import() {
        let mut service = AgeEncryptionService::new();
        service.initialize();

        let data = b"Hello, World!".to_vec();
        service
            .encrypt_file("test.txt".into(), data, vec!["default".into()])
            .unwrap();

        let export = service.export_data();

        let mut service2 = AgeEncryptionService::new();
        service2.import_data(export);

        assert_eq!(
            service2.get_statistics().total_encrypted,
            service.get_statistics().total_encrypted
        );
        assert_eq!(
            service2.get_statistics().total_recipients,
            service.get_statistics().total_recipients
        );
    }
}
