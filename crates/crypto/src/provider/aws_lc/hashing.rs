use aws_lc_rs::digest::{
    Algorithm, SHA1_FOR_LEGACY_USE_ONLY, SHA3_256, SHA3_384, SHA3_512, SHA256, SHA384, SHA512,
    digest,
};

use super::AwsLcProvider;
use crate::provider::{DigestProvider, HashAlg, Result, XofAlg};

fn find_digest(alg: HashAlg) -> &'static Algorithm {
    match alg {
        HashAlg::Sha1 => &SHA1_FOR_LEGACY_USE_ONLY,
        HashAlg::Sha256 => &SHA256,
        HashAlg::Sha384 => &SHA384,
        HashAlg::Sha512 => &SHA512,
        HashAlg::Sha3_256 => &SHA3_256,
        HashAlg::Sha3_384 => &SHA3_384,
        HashAlg::Sha3_512 => &SHA3_512,
    }
}

impl DigestProvider for AwsLcProvider {
    /// Nothing fails in SHA-1 or SHA-2; SHA-3 panics where memory runs out.
    fn hash(&self, alg: HashAlg, data: &[u8]) -> Result<Vec<u8>> {
        Ok(digest(find_digest(alg), data).as_ref().to_vec())
    }

    fn xof(&self, alg: XofAlg, data: &[u8], len: usize) -> Result<Vec<u8>> {
        self.left.xof(alg, data, len)
    }
}
