//! PRF output-length benchmark. Shared implementation in tests/support/.
#![cfg(feature = "fast-prf-tfhe-private-input")]
#[path = "support/prf_scaling.rs"]
mod benchmark;

#[test]
#[ignore = "expensive: ten measured TFHE evaluations per output length plus warm-up"]
fn prf_output_length_scaling_64() {
    benchmark::run(&[64], "TFHE PRIVATE-INPUT PRF: 64-BYTE REPEAT");
}
