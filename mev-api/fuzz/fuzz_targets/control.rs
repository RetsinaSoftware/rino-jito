#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    mev_api_fuzz::control::run(data);
});
