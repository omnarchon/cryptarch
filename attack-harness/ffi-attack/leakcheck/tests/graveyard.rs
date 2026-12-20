//! A global allocator that keeps a copy of every block freed while CAPTURE is on,
//! so a test can look for secrets that were freed without being wiped.
#![allow(dead_code, unsafe_code)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

pub static CAPTURE: AtomicBool = AtomicBool::new(false);
const N: usize = 600_000;
static SLOTS: [AtomicPtr<u8>; N] = [const { AtomicPtr::new(null_mut()) }; N];
static LENS: [AtomicUsize; N] = [const { AtomicUsize::new(0) }; N];
static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Graveyard;
unsafe impl GlobalAlloc for Graveyard {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { System.alloc(l) } }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { unsafe { System.alloc_zeroed(l) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if CAPTURE.load(Ordering::Relaxed) && l.size() > 0 {
            let i = NEXT.fetch_add(1, Ordering::Relaxed);
            if i < N {
                let c = unsafe { System.alloc(Layout::from_size_align_unchecked(l.size(), 1)) };
                if !c.is_null() {
                    unsafe { std::ptr::copy_nonoverlapping(p, c, l.size()) };
                    SLOTS[i].store(c, Ordering::Relaxed);
                    LENS[i].store(l.size(), Ordering::Relaxed);
                }
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

pub fn reset() { for i in 0..NEXT.load(Ordering::Relaxed).min(N) { SLOTS[i].store(null_mut(), Ordering::Relaxed); LENS[i].store(0, Ordering::Relaxed); } NEXT.store(0, Ordering::Relaxed); }
pub fn blocks() -> usize { NEXT.load(Ordering::Relaxed).min(N) }
/// (block size, offset) of every captured block that contains `needle`.
pub fn find(needle: &[u8]) -> Vec<(usize, usize)> {
    let mut out = vec![];
    for i in 0..blocks() {
        let (p, n) = (SLOTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed));
        if p.is_null() || n < needle.len() { continue; }
        let s = unsafe { std::slice::from_raw_parts(p, n) };
        if let Some(off) = s.windows(needle.len()).position(|w| w == needle) { out.push((n, off)); }
    }
    out
}
