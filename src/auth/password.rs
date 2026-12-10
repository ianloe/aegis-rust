use rand::RngCore;
use scrypt::{Params, scrypt};
use subtle::ConstantTimeEq;

const KEY_LENGTH: usize = 64;

/// Hashes a plaintext password using scrypt (N=16384, r=8, p=1, dkLen=64)
/// with a random 16-byte hex salt, matching Node's `crypto.scryptSync`.
pub fn hash_password(password: &str) -> String {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt_hex = hex::encode(salt_bytes);

    let params = Params::new(14, 8, 1, KEY_LENGTH).expect("valid scrypt params");
    let mut output = [0u8; KEY_LENGTH];
    scrypt(
        password.as_bytes(),
        salt_hex.as_bytes(),
        &params,
        &mut output,
    )
    .expect("scrypt hash failed");

    format!("{salt_hex}:{}", hex::encode(output))
}

/// Verifies a plaintext password against a stored `salt:hash` string in constant time.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let Some((salt_hex, key_hex)) = stored_hash.split_once(':') else {
        return false;
    };
    if salt_hex.is_empty() || key_hex.is_empty() {
        return false;
    }
    let Ok(key_bytes) = hex::decode(key_hex) else {
        return false;
    };
    if key_bytes.len() != KEY_LENGTH {
        return false;
    }

    let params = Params::new(14, 8, 1, KEY_LENGTH).expect("valid scrypt params");
    let mut derived = [0u8; KEY_LENGTH];
    if scrypt(
        password.as_bytes(),
        salt_hex.as_bytes(),
        &params,
        &mut derived,
    )
    .is_err()
    {
        return false;
    }

    key_bytes.as_slice().ct_eq(&derived).into()
}
