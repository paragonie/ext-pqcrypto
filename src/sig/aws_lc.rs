use super::SigOps;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
    ML_DSA_87_SIGNING,
};

macro_rules! impl_mldsa {
    ($ops:ident, $alg:ident, $param:ty) => {
        pub struct $ops;

        impl SigOps for $ops {
            fn generate() -> Result<(Vec<u8>, Vec<u8>), String> {
                let kp = PqdsaKeyPair::generate(&$alg)
                    .map_err(|_| "ML-DSA key generation failed".to_string())?;
                let seed = kp
                    .seed()
                    .map_err(|_| "ML-DSA seed export failed".to_string())?;
                Ok((seed.as_ref().to_vec(), kp.public_key().as_ref().to_vec()))
            }

            fn keypair_from_seed(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
                if seed.len() != Self::seed_len() {
                    return Err(format!(
                        "Invalid seed length: expected 32, got {}",
                        seed.len()
                    ));
                }
                let kp = PqdsaKeyPair::from_seed(&$alg, seed)
                    .map_err(|_| "ML-DSA key derivation failed".to_string())?;
                Ok((seed.to_vec(), kp.public_key().as_ref().to_vec()))
            }

            fn sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
                let kp =
                    PqdsaKeyPair::from_seed(&$alg, seed).map_err(|_| "Invalid seed".to_string())?;
                let mut signature = vec![0; $alg.signature_len()];
                kp.sign(msg, &mut signature)
                    .map_err(|_| "ML-DSA signing failed".to_string())?;
                Ok(signature)
            }

            fn verify(vk: &[u8], sig: &[u8], msg: &[u8]) -> Result<bool, String> {
                if vk.len() != Self::vk_len() {
                    return Err("Invalid verifying key length".to_string());
                }
                if sig.len() != $alg.signature_len() {
                    return Err("Invalid signature length".to_string());
                }
                let key = UnparsedPublicKey::new($alg.verification_algorithm(), vk);
                if key.verify(msg, sig).is_ok() {
                    return Ok(true);
                }
                // AWS-LC reports all verification failures alike. Preserve the PHP
                // exception for malformed encodings without retrying verification.
                ml_dsa::Signature::<$param>::try_from(sig)
                    .map_err(|_| "Invalid signature".to_string())?;
                Ok(false)
            }

            fn seed_len() -> usize {
                $alg.seed_len()
            }

            fn vk_len() -> usize {
                $alg.public_key_len()
            }
        }
    };
}

impl_mldsa!(MlDsa44Ops, ML_DSA_44_SIGNING, ml_dsa::MlDsa44);
impl_mldsa!(MlDsa65Ops, ML_DSA_65_SIGNING, ml_dsa::MlDsa65);
impl_mldsa!(MlDsa87Ops, ML_DSA_87_SIGNING, ml_dsa::MlDsa87);
