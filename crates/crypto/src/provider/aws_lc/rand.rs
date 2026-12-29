use crate::provider::{CryptoError, RandProvider, Result};

/// The random numbers of AWS-LC. A failure of its generator stops the process: it
/// is not returned.
pub struct AwsLcRand;

impl RandProvider for AwsLcRand {
    fn fill(&self, buf: &mut [u8]) -> Result<()> {
        aws_lc_rs::rand::fill(buf).map_err(|_| CryptoError::OperationFailed)
    }
}
