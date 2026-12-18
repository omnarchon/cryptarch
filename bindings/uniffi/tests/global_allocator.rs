//! The library's own global allocator is installed (issue #33, review of
//! PR 40 L-4). The unit tests swap in a spy allocator, so they cannot see
//! the production one; an integration test links the library as an app
//! does, with its real `#[global_allocator]`.
#![cfg(all(feature = "wipe-on-free", debug_assertions))]

#[test]
fn library_installs_the_wiping_allocator() {
    let before = pqratchet_uniffi::wiped_blocks();
    let v = std::hint::black_box(vec![0xA5u8; 4096]);
    drop(v);
    assert!(
        pqratchet_uniffi::wiped_blocks() > before,
        "freed block was not wiped: WipeOnFree is not the global allocator"
    );
}
