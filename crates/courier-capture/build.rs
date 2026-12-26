//! Refuses a release build with the writer of the key log. The library has a second check for
//! `debug_assertions`. An environment variable or a profile can change that setting in a
//! release build. It cannot change `PROFILE`: cargo sets it to `release` for every profile
//! that inherits from `release`.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let set = |name| std::env::var(name).ok();
    if set("CARGO_FEATURE_KEYLOG").is_some() && set("PROFILE").as_deref() != Some("debug") {
        println!("cargo::error=the feature `keylog` is for test builds: build without --release");
    }
}
