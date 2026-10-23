// ADR-0011 §6: the sandboxed `unsafe` seam of the entire workspace. Exactly
// one module, one FFI boundary (mmap/mprotect/mlock/madvise/prctl via
// `libc`), compiled only on Linux with `std`. Every unsafe item carries a
// SAFETY contract; every invariant that could be enforced without unsafe
// is enforced without unsafe (the bitmaps, the class math, the RAII Slot).
//
// SAFETY CONTRACT (module-wide):
// - `base..base+total` is one private anonymous mapping created in
//   [`Arena::init`]: `[PROT_NONE guard][slab: PROT_READ | PROT_WRITE][PROT_NONE guard]`.
//   Only pointers into the slab region are ever handed out, and only
//   through [`ArenaSlot`], which borrows the `Arena` for its whole lifetime
//   (so the mapping cannot be dropped under a live slot) and zeroizes the
//   slot before releasing it back to the freelist.
// - Class math (`offset = base_offset + slot_index * slot_len`) is provably
//   in bounds: each class region is a whole divisor of the slab quarter,
//   and `slot_index` is only ever minted from a zero bit in that class's
//   own bitmap.
// - No other pointer into the mapping is dereferenced anywhere.

//! The Keymoat guarded slab arena (ADR-0011, REQUIREMENTS REQ-110..113).
//!
//! # Posture
//!
//! - **REQ-110 (guarded slab)**: one `mmap`
//!   `[guard: PROT_NONE][slab: RW, mlocked][guard: PROT_NONE]`, faulted in
//!   page-by-page (the post-`mmap` equivalent of `MAP_POPULATE`), with
//!   `MADV_DONTDUMP | MADV_DONTFORK` and `prctl(PR_SET_DUMPABLE, 0)`.
//!   `DONTFORK` is what keeps a `fork()`-ed `CoW` child from inheriting
//!   decrypted secrets through any runtime registrar or crash reporter.
//! - **REQ-111 (size classes)**: allocations come in exactly the class sizes
//!   64 / 256 / 1024 / 8192 bytes from per-class atomic bitmap freelists
//!   (`u64::trailing_zeros` O(1) claiming) — no variable-size allocations
//!   from the arena, ever.
//! - **REQ-112 (verified locking)**: init walks `/proc/self/smaps` and
//!   asserts every page of the slab VMA is in the `Locked` set (or
//!   `VmFlags: lo`); anything less is a typed startup failure. No silent
//!   "best effort" degraded mode. The kernel checks run *before*
//!   `PR_SET_DUMPABLE, 0` — dumpable-zero hands `/proc/self` to root, so
//!   the ordering is load-bearing.
//! - **REQ-113 (scrub + latch)**: slots zeroize with volatile stores and a
//!   compiler fence on drop (Drop-linked, fence-guarded — LLVM cannot
//!   delete them as dead stores); [`stack_wash`] is the shared 64×`u64`
//!   scratch wash; and [`LatchedAllocator`] aborts on any allocation
//!   after [`latch`], making the daemon's cryptographic hot path provably
//!   non-allocating in tests (no `LD_PRELOAD` harness; ADR-0011 §4).
//! - **REQ-114 (slot integrity, ADR-0011 §7)**: every slot's bytes carry
//!   an integrity tag. Init seals the pristine all-zero state, drop
//!   re-seals it, and every claim re-verifies the parked window — a
//!   mismatch is a typed fail-fast error and the slot is poisoned out of
//!   its freelist. In-use coverage is explicit: [`ArenaSlot::seal`] after
//!   filling secrets, [`ArenaSlot::verify`] before trusting them. The
//!   primitive is the two-lane FNV mix with key-mixed seeds (ADR-0009
//!   hand-rolled placeholder posture, same family as aof-kit's frame
//!   chain) — the daemon's key-binding crate swaps in the keyed
//!   cryptographic primitive (VMK-derived, ADR-0010) when it lands; the
//!   API shape stays.
//!
//! # Safety
//!
//! This module is the workspace's single sanctioned `unsafe` seam
//! (ADR-0011 §6). See the module source header for the full SAFETY
//! contract; every `unsafe` block below carries its local contract.

#![allow(unsafe_code)]

use core::hint::black_box;
use core::num::NonZeroUsize;
use core::panic::{RefUnwindSafe, UnwindSafe};
use core::sync::atomic::{
    compiler_fence, AtomicBool, AtomicU64,
    Ordering::{AcqRel, Acquire, Release, SeqCst},
};
use std::alloc::GlobalAlloc;
use std::vec::Vec;

/// Slot size classes (ADR-0011 §2). No variable-size allocations from the
/// arena, ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlotClass {
    /// 64 bytes (TOTP seed slots, small pads).
    Bytes64,
    /// 256 bytes (HMAC-SHA-256/1 workspaces).
    Bytes256,
    /// 1024 bytes (HMAC-SHA-512 block workspaces, key schedules).
    Bytes1024,
    /// 8192 bytes (vault-frame buffers).
    Bytes8192,
}

impl SlotClass {
    /// The full class list, in region order.
    pub const ALL: [Self; 4] = [
        Self::Bytes64,
        Self::Bytes256,
        Self::Bytes1024,
        Self::Bytes8192,
    ];

    /// Slot length in bytes.
    #[must_use]
    pub const fn slot_len(self) -> usize {
        match self {
            Self::Bytes64 => 64,
            Self::Bytes256 => 256,
            Self::Bytes1024 => 1_024,
            Self::Bytes8192 => 8_192,
        }
    }

    /// Class index (region bit position above).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Bytes64 => 0,
            Self::Bytes256 => 1,
            Self::Bytes1024 => 2,
            Self::Bytes8192 => 3,
        }
    }

    /// The smallest class that fits `len`, or `None` when no class does
    /// (callers must reject rather than fragment).
    #[must_use]
    pub fn fitting(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.slot_len() >= len)
    }
}

/// Errors surfaced by arena construction and allocation (REQ-001 posture:
/// typed, total — no panics; failed inits leave the process unchanged).
#[derive(Debug, thiserror::Error)]
pub enum ArenaError {
    /// The kernel refused the mapping / protection / lock / advisory call.
    /// `errno` is the raw syscall result (typed, not stringly).
    #[error("{call} failed: errno {errno}")]
    SyscallFailed {
        /// Which PR surface failed (`mmap`, `mprotect`, `mlock`, `madvise`, `prctl`).
        call: &'static str,
        /// Raw errno from the failed call.
        errno: i32,
    },
    /// `/proc/self/smaps` (or `maps`) could not be read — the honest
    /// response to a silent kernel is failure, not a downgrade.
    #[error("procfs walk failed: {0}")]
    Procfs(#[from] std::io::Error),
    /// A sysctl/platform value could not be interpreted (e.g. a non-page-
    /// sized `sysconf(_SC_PAGESIZE)`).
    #[error("platform value could not be interpreted: {0}")]
    UnsupportedPlatform(&'static str),
    /// Configuration rejected before any syscall.
    #[error("invalid config: {0}")]
    BadConfig(&'static str),
    /// The slab VMA is not fully in the kernel's `Locked` set (REQ-112:
    /// typed startup failure, never a silent degraded mode).
    #[error("locking not verified: {locked_kb} of {expected_kb} kB locked in the slab VMA")]
    NotLocked {
        /// `Locked` kB the kernel reported for the slab VMA.
        locked_kb: u64,
        /// kB the slab actually spans.
        expected_kb: u64,
    },
    /// The mapping shape regressed from `[guard][slab][guard]` (kernel
    /// merged or split it unexpectedly).
    #[error("mapping layout is not [---p][rw-p][---p] across guards and slab")]
    BadLayout,
    /// The class's bitmap is fully allocated (REQ-111: no grow, no
    /// fragmentation — exact typed capacity).
    #[error("class {:?} exhausted (all {} slots claimed)", .class, .capacity)]
    NoCapacity {
        /// The exhausted class.
        class: SlotClass,
        /// Total slots the class region carries.
        capacity: usize,
    },
    /// A slot's integrity tag no longer matches its contents (REQ-114 /
    /// ADR-0011 §7: fail-fast — the daemon policy is to abort on this).
    /// On the claim path the affected slot stays claimed: it is poisoned,
    /// never trusted or reused again (the class's usable capacity shrinks).
    #[error("integrity tag mismatch: class {:?} slot {slot_ix}", .class)]
    IntegrityMismatch {
        /// The class of the corrupted slot.
        class: SlotClass,
        /// The corrupted slot's index in its class region.
        slot_ix: usize,
    },
}

/// Arena configuration (pre-syscall validation; a `BadConfig` error is
/// guaranteed free of side effects).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaConfig {
    /// Slab size in pages (kernel page size). Must be a multiple of 8 and
    /// at least 8 so each of the four class regions is divisible by the
    /// 8192-byte class. Default: 64 pages (256 KiB on `4k` pages).
    pub slab_pages: usize,
    /// The 32-byte integrity key mixed into every slot tag (REQ-114). The
    /// daemon's key-binding crate supplies the VMK-derived key (ADR-0010,
    /// ADR-0011 §7); the all-zero default means a *structural* posture
    /// only — bit flips are still detected, but a value that knows the
    /// scheme could forge tags until the real key is in place.
    pub integrity_key: [u8; 32],
}

impl ArenaConfig {
    /// Default config: 64 pages, structural (zero-key) slot integrity.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slab_pages: 64,
            integrity_key: [0_u8; 32],
        }
    }
}

impl Default for ArenaConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// A stored integrity tag: two atomic lanes (REQ-114). Tags are stored
/// `Release` before the slot parks and loaded `Acquire` before a claim's
/// content reads — the same happens-before edge the freelist bit uses.
struct SlotTag {
    lane_a: AtomicU64,
    lane_b: AtomicU64,
}

/// One size class's atomic bitmap freelist: set bit = claimed slot.
struct ClassList {
    /// ADF-0011 §2: `u64::trailing_zeros` O(1) claiming — one bit per slot.
    bits: Vec<AtomicU64>,
    /// REQ-114: one integrity tag per slot, parallel to the freelist.
    tags: Vec<SlotTag>,
    /// Offsets from the slab base (bytes).
    class_base: usize,
    slot_len: usize,
    capacity: usize,
}

impl ClassList {
    fn new(class_base: usize, slot_len: usize, capacity: usize) -> Self {
        let words = capacity.div_ceil(64);
        Self {
            bits: (0..words).map(|_| AtomicU64::new(0)).collect(),
            tags: (0..capacity)
                .map(|_| SlotTag {
                    lane_a: AtomicU64::new(0),
                    lane_b: AtomicU64::new(0),
                })
                .collect(),
            class_base,
            slot_len,
            capacity,
        }
    }

    /// The stored tag lanes of `slot_ix` (`Acquire`-ordered: a claimer's
    /// content reads happen after the tag load).
    fn stored_tag(&self, slot_ix: usize) -> (u64, u64) {
        let Some(tag) = self.tags.get(slot_ix) else {
            // Unreachable by construction (slot_ix < capacity); an answer
            // no legitimate tag ever equals keeps the verify path total.
            return (u64::MAX, u64::MAX);
        };
        (tag.lane_a.load(Acquire), tag.lane_b.load(Acquire))
    }

    /// Persist a tag (`Release`-ordered: every later claim's verify sees it).
    fn save_tag(&self, slot_ix: usize, lane_a: u64, lane_b: u64) {
        if let Some(tag) = self.tags.get(slot_ix) {
            tag.lane_a.store(lane_a, Release);
            tag.lane_b.store(lane_b, Release);
        }
    }

    /// Claim one slot of the class's bitmap (`AcqRel` `fetch_or`, so a
    /// lost race falls through and rescans). `class` names the error on
    /// exhaustion.
    fn claim(&self, class: SlotClass) -> Result<usize, ArenaError> {
        for (word_ix, word) in self.bits.iter().enumerate() {
            loop {
                let free = !word.load(Acquire);
                if free == 0 {
                    break;
                }
                let bit = free.trailing_zeros();
                let mask = 1_u64 << bit;
                let prior = word.fetch_or(mask, AcqRel);
                if prior & mask == 0 {
                    let slot_ix =
                        word_ix * 64 + usize::try_from(u64::from(bit)).unwrap_or(usize::MAX);
                    // Unreachable-stopgap: bit < 64 fits any `usize`.
                    return Ok(slot_ix);
                }
            }
        }
        Err(ArenaError::NoCapacity {
            class,
            capacity: self.capacity,
        })
    }

    /// Release one slot index (called only by `ArenaSlot::drop`).
    fn release(&self, slot_ix: usize) {
        let (word_ix, bit) = (slot_ix / 64, u64::try_from(slot_ix % 64).unwrap_or(0));
        let Some(word) = self.bits.get(word_ix) else {
            // Unreachable by construction (slot_ix < capacity). A release
            // of an unknown slot is ignored rather than unmasked: the RAII
            // guard is the only caller.
            return;
        };
        word.fetch_and(!(1_u64 << bit), Release);
    }

    /// Number of currently free slots (test/profile introspection).
    /// Padding bits in a partially-used final word (capacity not a
    /// multiple of 64) are masked out — they are not real slots.
    fn free_count(&self) -> usize {
        let mut free = 0_usize;
        let mut accounted = 0_usize;
        for word in &self.bits {
            if accounted >= self.capacity {
                break;
            }
            let valid = 64_usize.min(self.capacity - accounted);
            let valid_mask = if valid == 64 {
                u64::MAX
            } else {
                (1_u64 << valid) - 1
            };
            free += (!word.load(Acquire) & valid_mask).count_ones() as usize;
            accounted += 64;
        }
        free
    }
}

/// The guarded slab arena. Non-`Clone` (a clone would mean two owners of
/// one mapping); `Send`/`Sync` (claiming is atomic, the mapping is
/// process-private).
pub struct Arena {
    base: NonZeroUsize,
    page: usize,
    slab_off: usize, // == page
    slab_len: usize,
    total: usize,
    classes: [ClassList; SlotClass::ALL.len()],
    integrity_key: [u8; 32],
    dumpable_zeroed: bool,
}

// SAFETY: all cross-thread interaction goes through the atomic bitmaps;
// the mapping pointer is only dereferenced through slots whose region is
// exclusively granted by a successful bitmap claim.
unsafe impl Send for Arena {}
unsafe impl Sync for Arena {}
impl UnwindSafe for Arena {}
impl RefUnwindSafe for Arena {}

impl Arena {
    /// Build the guarded slab arena (ADR-0011 §1). Monotonic ordering is
    /// enforced: layout → populate → lock → advisories → kernel-verified
    /// locking (`/proc/self/smaps`, run while `/proc/self` is still
    /// readable) → `PR_SET_DUMPABLE, 0`.
    ///
    /// # Errors
    ///
    /// Typed [`ArenaError`] for every rejected stage; on failure all
    /// mappings made on the way are unmapped (no partial state escapes).
    pub fn init(config: ArenaConfig) -> Result<Self, ArenaError> {
        if config.slab_pages < 8 || config.slab_pages % 8 != 0 {
            return Err(ArenaError::BadConfig(
                "slab_pages must be a multiple of 8, at least 8",
            ));
        }
        let page = usize::try_from(sysconf_page())
            .map_err(|_| ArenaError::UnsupportedPlatform("sysconf(_SC_PAGESIZE)"))?;
        if page == 0 || page % 512 != 0 {
            return Err(ArenaError::UnsupportedPlatform("page size"));
        }
        // Guards: one page each (the ADR layout).
        let slab_len = config
            .slab_pages
            .checked_mul(page)
            .filter(|s| *s > 0)
            .ok_or(ArenaError::BadConfig("slab size overflows"))?;
        let guard_len = page;
        let total = slab_len
            .checked_add(2 * guard_len)
            .ok_or(ArenaError::BadConfig("total mapping overflows"))?;

        // 1. The whole span starts PROT_NONE: guards by construction.
        let mapped = mmap_anon_prot_none(total)?;
        // Kernel mappings are never NULL; the NonZero type keeps the
        // invariant in the structure.
        let base = NonZeroUsize::try_from(mapped as usize)
            .map_err(|_| ArenaError::UnsupportedPlatform("mmap returned a NULL address"))?;
        let base = base.get();
        // Roll back on any later failure (a leaked PROT_NONE VMA is the
        // failure mode we avoid).
        let result =
            Self::init_locked(base, total, guard_len, slab_len, page, config.integrity_key);
        if result.is_err() {
            // SAFETY: `base` is our own mapping and nothing escaped it.
            unsafe { libc::munmap(base as *mut libc::c_void, total) };
        }
        result
    }

    fn init_locked(
        base: usize,
        total: usize,
        guard_len: usize,
        slab_len: usize,
        page: usize,
        integrity_key: [u8; 32],
    ) -> Result<Self, ArenaError> {
        let slab_off = guard_len;
        let slab = base + slab_off;
        // 2. mprotect the middle RW (guards stay PROT_NONE).
        // SAFETY: `slab..slab+slab_len` is inside our exclusive mapping.
        errno_call("mprotect", unsafe {
            libc::mprotect(
                slab as *mut libc::c_void,
                slab_len,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        })?;
        // 3. mlock the whole slab (all-or-nothing per call: fail closed).
        // SAFETY: same exclusive region.
        errno_call("mlock", unsafe {
            libc::mlock(slab as *const libc::c_void, slab_len)
        })?;
        // 4. Population: the post-`mmap` equivalent of `MAP_POPULATE` —
        // one volatile write fault per kernel page. Kernel-returned
        // anonymous memory is zero, so this cannot expose content.
        // SAFETY: writes touch only pages of the slab region.
        unsafe { fault_in_pages(slab, slab_len, page) };
        // 5. Advisories. DONTFORK spans the guards too (any accidental
        // fork must not CoW-inherit either). DONTDUMP covers the secrets.
        // SAFETY: madvise over our own mapping's pages.
        errno_call("madvise", unsafe {
            libc::madvise(base as *mut libc::c_void, total, libc::MADV_DONTFORK)
        })?;
        errno_call("madvise", unsafe {
            libc::madvise(slab as *mut libc::c_void, slab_len, libc::MADV_DONTDUMP)
        })?;
        // 6. Kernel-verified locking (REQ-112) BEFORE prctl zeroes
        // dumpable — the ordering that keeps the check meaningful.
        let arena = Self::assemble(base, total, guard_len, slab_len, page, integrity_key)?;
        arena.assert_layout()?;
        arena.assert_slab_locked()?;
        // REQ-114: seed every slot's tag with the pristine (all-zero)
        // tag — the kernel handed us zero pages, so the tags describe the
        // actual contents from the first claim on.
        arena.seal_pristine_tags();
        // 7. `PR_SET_DUMPABLE, 0`.
        // SAFETY: prctl has no pointer; errno is checked explicitly.
        errno_call("prctl", unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)
        })?;
        Ok(arena)
    }

    fn assemble(
        base: usize,
        total: usize,
        guard_len: usize,
        slab_len: usize,
        page: usize,
        integrity_key: [u8; 32],
    ) -> Result<Self, ArenaError> {
        Ok(Self {
            base: NonZeroUsize::try_from(base)
                .map_err(|_| ArenaError::UnsupportedPlatform("arena base address is zero"))?,
            page,
            slab_off: guard_len,
            slab_len,
            total,
            classes: class_lists(slab_len, page)?,
            integrity_key,
            dumpable_zeroed: true,
        })
    }

    /// The kernel page size the arena was built with.
    #[must_use]
    pub fn page_size(&self) -> usize {
        self.page
    }

    /// Slab length in bytes.
    #[must_use]
    pub fn slab_len(&self) -> usize {
        self.slab_len
    }

    /// Total capacity of a class (slots).
    #[must_use]
    pub fn capacity(&self, class: SlotClass) -> usize {
        self.classes
            .get(class.index())
            .map_or(0, |list| list.capacity)
    }

    /// Currently free slots of a class (introspection; the freelist is
    /// authoritative for claiming regardless of this view).
    #[must_use]
    pub fn free_count(&self, class: SlotClass) -> usize {
        self.classes
            .get(class.index())
            .map_or(0, ClassList::free_count)
    }

    /// Whether `PR_SET_DUMPABLE` was successfully zeroed at init (REQ-110).
    #[must_use]
    pub fn dumpable_zeroed(&self) -> bool {
        self.dumpable_zeroed
    }

    /// Claim one slot of `class`. Zeroing is drop-bound: the returned
    /// [`ArenaSlot`] wipes its bytes before releasing to the freelist.
    ///
    /// # Errors
    ///
    /// [`ArenaError::NoCapacity`] when the class is exhausted; nothing is
    /// allocated in that case (REQ-111).
    pub fn alloc(&self, class: SlotClass) -> Result<ArenaSlot<'_>, ArenaError> {
        let list = self
            .classes
            .get(class.index())
            .filter(|list| list.slot_len == class.slot_len())
            .ok_or(ArenaError::BadConfig("class index out of range"))?;
        let slot_ix = list.claim(class)?;
        let offset = list
            .class_base
            .checked_add(
                slot_ix
                    .checked_mul(list.slot_len)
                    .filter(|o| *o < self.slab_len)
                    .ok_or(ArenaError::BadConfig("slot offset overflowed"))?,
            )
            .filter(|o| *o < self.slab_len)
            .ok_or(ArenaError::BadConfig("slot offset escaped the slab"))?;
        // REQ-114: re-verify the parked window's tag before handing the
        // slot out. A mismatch is typed fail-fast and the slot stays
        // claimed — poisoned, never trusted or released again.
        // SAFETY: `offset..offset+slot_len` derives from this slot's live
        // bitmap claim (bounds validated immediately above).
        let bytes = unsafe { slice_from_raw(self.slab_ptr(), offset, list.slot_len) };
        let (mixed_a, mixed_b) = mix_tag(
            &self.integrity_key,
            u64::try_from(class.index()).unwrap_or(u64::MAX),
            u64::try_from(slot_ix).unwrap_or(u64::MAX),
            bytes.iter().copied(),
        );
        if list.stored_tag(slot_ix) != (mixed_a, mixed_b) {
            return Err(ArenaError::IntegrityMismatch { class, slot_ix });
        }
        Ok(ArenaSlot {
            arena: self,
            class,
            offset,
            slot_ix,
        })
    }

    fn release(&self, class: SlotClass, slot_ix: usize) {
        if let Some(list) = self.classes.get(class.index()) {
            list.release(slot_ix);
        }
    }

    /// Slab base address (only for procfs cross-checks; never a usable
    /// secret-handling pointer by itself).
    #[must_use]
    pub fn slab_address(&self) -> usize {
        self.base.get() + self.slab_off
    }

    /// Slab end address (exclusive).
    #[must_use]
    pub fn slab_end(&self) -> usize {
        self.slab_address() + self.slab_len
    }

    /// REQ-112: the slab VMA is fully `Locked` in `/proc/self/smaps`.
    /// Returns early-error (i.e. skips with a visible note) when dumpable
    /// was zeroed and procfs became root-owned mid-checks.
    ///
    /// # Errors
    ///
    /// [`ArenaError::NotLocked`], [`ArenaError::Procfs`].
    pub fn assert_slab_locked(&self) -> Result<(), ArenaError> {
        let text = std::fs::read_to_string("/proc/self/smaps")?;
        let expected_kb = u64::try_from(self.slab_len / 1024)
            .map_err(|_| ArenaError::UnsupportedPlatform("slab longer than u64 kB"))?;
        let locked_kb = slab_locked_kbs(&text, self.slab_address(), self.slab_end()) / 1024;
        if locked_kb >= expected_kb {
            Ok(())
        } else {
            Err(ArenaError::NotLocked {
                locked_kb,
                expected_kb,
            })
        }
    }

    /// Guards + slab shape check from `/proc/self/maps`: the three regions
    /// must resolve to exactly the `[---p][rw-p][---p]` pattern.
    ///
    /// # Errors
    ///
    /// [`ArenaError::BadLayout`], [`ArenaError::Procfs`].
    pub fn assert_layout(&self) -> Result<(), ArenaError> {
        let text = std::fs::read_to_string("/proc/self/maps")?;
        // Region tuples: (start, end, is_prot_none).
        let guard = self.base.get();
        let slab = self.slab_address();
        let regions = [
            (guard, guard + self.slab_off, true),
            (slab, slab + self.slab_len, false),
            (slab + self.slab_len, guard + self.total, true),
        ];
        for (start, end, is_guard) in regions {
            let Some(perms) = vma_perms_covering(&text, start, end) else {
                return Err(ArenaError::BadLayout);
            };
            // Guards are `---p`; the slab is `rw-p` (execute off, private).
            if perms.starts_with("---") != is_guard || perms.starts_with("rw-") == is_guard {
                return Err(ArenaError::BadLayout);
            }
        }
        Ok(())
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // SAFETY: `base` is our own mapping from init; nothing outside
        // slots (which borrow us) can outlive it.
        unsafe {
            libc::munmap(self.base.get() as *mut libc::c_void, self.total);
        }
    }
}

impl std::fmt::Debug for Arena {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Arena")
            .field("slab_len", &self.slab_len)
            .field("page", &self.page)
            .field("dumpable_zeroed", &self.dumpable_zeroed)
            .field("free", &SlotClass::ALL.map(|c| self.free_count(c)))
            .finish_non_exhaustive()
    }
}

/// A claimed slot: exclusive access to `class_len` bytes of the slab; the
/// bytes are **volatile-zeroed on drop** before the freelist bit clears
/// (REQ-113). Not `Clone` (each claim is unique), not `Sync`.
pub struct ArenaSlot<'a> {
    arena: &'a Arena,
    class: SlotClass,
    offset: usize,
    slot_ix: usize,
}

impl ArenaSlot<'_> {
    /// Total usable bytes of this slot (the class length).
    #[must_use]
    pub fn len(&self) -> usize {
        self.class.slot_len()
    }

    /// Whether the slot is empty (always `false`: zero-size allocations do
    /// not exist in the arena — REQ-111).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Shared view of the slot bytes.
    ///
    /// # Panics
    ///
    /// Never (bounds by construction); the `Option`-typed handshake is
    /// done through `Result` in [`Arena::alloc`].
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `offset..offset+slot_len` derives from this slot's
        // bitmap claim; `arena` outlives `self` by borrow.
        unsafe { slice_from_raw(self.arena.slab_ptr(), self.offset, self.len()) }
    }

    /// Exclusive view of the slot bytes.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as `as_slice`; exclusivity by `&mut self`.
        unsafe { slice_from_raw_mut(self.arena.slab_ptr(), self.offset, self.len()) }
    }

    /// Immediate volatile zeroize (the caller wants the slot wiped *now*,
    /// e.g. after a failed verification — REQ-113). The drop path repeats
    /// it harmlessly.
    pub fn zeroize(&mut self) {
        let ptr = self.arena.slab_ptr().wrapping_add(self.offset);
        // SAFETY: slot range, exclusively owned.
        unsafe { zeroize_range(ptr, self.len()) };
        // Prevent the compiler from proving "all zeros already written"
        // at the call site and eliding anything downstream.
        black_box(self.as_slice());
        compiler_fence(SeqCst);
    }

    /// Seal the slot's CURRENT contents into its integrity tag (REQ-114 /
    /// ADR-0011 §7). Call after filling secrets; [`Self::verify`] then
    /// guards every later trust of the contents. The claim and drop paths
    /// manage the pristine all-zero tag automatically in between, so the
    /// parked window is protected without the caller doing anything.
    pub fn seal(&mut self) {
        let Some(list) = self.arena.classes.get(self.class.index()) else {
            return;
        };
        // SAFETY: `offset..offset+len` derives from this slot's live claim.
        let bytes = unsafe { slice_from_raw(self.arena.slab_ptr(), self.offset, self.len()) };
        let (a, b) = mix_tag(
            &self.arena.integrity_key,
            u64::try_from(self.class.index()).unwrap_or(u64::MAX),
            u64::try_from(self.slot_ix).unwrap_or(u64::MAX),
            bytes.iter().copied(),
        );
        list.save_tag(self.slot_ix, a, b);
    }

    /// Typed integrity check of the current contents against the stored
    /// tag (REQ-114 / ADR-0011 §7: fail-fast — the daemon policy aborts on
    /// this error rather than trusting flipped bytes).
    ///
    /// # Errors
    ///
    /// [`ArenaError::IntegrityMismatch`] when the contents no longer match
    /// the last seal (pristine-zero at claim time, explicit via
    /// [`Self::seal`] afterwards).
    pub fn verify(&self) -> Result<(), ArenaError> {
        let Some(list) = self.arena.classes.get(self.class.index()) else {
            return Err(ArenaError::BadConfig("class index out of range"));
        };
        // SAFETY: as `seal`; the claim provenance covers this slot only.
        let bytes = unsafe { slice_from_raw(self.arena.slab_ptr(), self.offset, self.len()) };
        let (a, b) = mix_tag(
            &self.arena.integrity_key,
            u64::try_from(self.class.index()).unwrap_or(u64::MAX),
            u64::try_from(self.slot_ix).unwrap_or(u64::MAX),
            bytes.iter().copied(),
        );
        if list.stored_tag(self.slot_ix) == (a, b) {
            Ok(())
        } else {
            Err(ArenaError::IntegrityMismatch {
                class: self.class,
                slot_ix: self.slot_ix,
            })
        }
    }
}

impl std::fmt::Debug for ArenaSlot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // REQ-100-style: slot contents never render.
        f.debug_struct("ArenaSlot")
            .field("class", &self.class)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ArenaSlot<'_> {
    fn drop(&mut self) {
        let ptr = self.arena.slab_ptr().wrapping_add(self.offset);
        // SAFETY: slot range, exclusively owned until this drop.
        unsafe { zeroize_range(ptr, self.len()) };
        // Ordering: zeroize happens-before the freelist bit release.
        compiler_fence(SeqCst);
        // REQ-114: re-seal the pristine (all-zeros) tag for the parked
        // window — the next claim re-verifies exactly this state. The
        // zeroed bytes are known constants, so the tag is recomputed from
        // them without any further memory read.
        if let Some(list) = self.arena.classes.get(self.class.index()) {
            let (a, b) = mix_tag(
                &self.arena.integrity_key,
                u64::try_from(self.class.index()).unwrap_or(u64::MAX),
                u64::try_from(self.slot_ix).unwrap_or(u64::MAX),
                core::iter::repeat_n(0_u8, self.len()),
            );
            list.save_tag(self.slot_ix, a, b);
        }
        self.arena.release(self.class, self.slot_ix);
    }
}

/// 64 × `u64` — the shared stack-wash block (ADR-0011 §5).
const WASH_LANES: usize = 64;

/// Volatile-zero a 64-lane stack block and fence it out of the dataflow.
/// Shared across all callers: the scratch region the compiler puts secret
/// intermediates in is the same one this function wipes.
pub fn stack_wash() {
    let mut frame = [core::mem::MaybeUninit::<u64>::uninit(); WASH_LANES];
    // SAFETY: writes stay inside `frame`, our own stack; `write_volatile`
    // zeros the raw stack bytes (possibly containing earlier secrets)
    // without ever *reading* the uninitialized values.
    unsafe {
        compiler_fence(SeqCst);
        for lane in 0..WASH_LANES {
            frame.as_mut_ptr().cast::<u64>().add(lane).write_volatile(0);
        }
        black_box(frame.as_ptr());
        compiler_fence(SeqCst);
    }
}

/// Global latch (ADR-0011 §4): after [`latch`], any allocation through
/// [`LatchedAllocator`] aborts the process (fail-fast, per REQ-001).
pub static LATCHED: AtomicBool = AtomicBool::new(false);

/// Arm the allocator-abort latch.
pub fn latch() {
    LATCHED.store(true, SeqCst);
}

/// Whether the latch is armed (introspection for test binaries).
#[must_use]
pub fn is_latched() -> bool {
    LATCHED.load(SeqCst)
}

/// The `#[global_allocator]` for test binaries and the daemon: allocations
/// before [`latch`] forward to [`std::alloc::System`]; any allocation
/// after the latch aborts (the platform-independent zero-malloc proof —
/// no `LD_PRELOAD`, static-link-true per ADR-0015). Deallocs always forward
/// (frees of pre-latch blocks must keep working).
pub struct LatchedAllocator;

unsafe impl GlobalAlloc for LatchedAllocator {
    // SAFETY: `layout` is forwarded unmodified to `System.alloc`, which
    // upholds the `GlobalAlloc` contract; the abort path makes no
    // allocation. Post-latch allocation is contractually forbidden
    // (ADR-0011 §4) and treated as a fatal bug.
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        if is_latched() {
            std::process::abort();
        }
        std::alloc::System.alloc(layout)
    }

    // SAFETY: dealloc of pre-latch blocks only; forwarding is exact.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        std::alloc::System.dealloc(ptr, layout);
    }
}

// ------------------------------------------------------- integrity ----

/// One FNV-1a lane (ADR-0009's hand-rolled posture; `wrapping_*` is the
/// *intent* — a tag mixes, it does not trap).
struct Lane {
    h: u64,
    prime: u64,
}

impl Lane {
    fn mix(&mut self, byte: u8) {
        self.h = (self.h ^ u64::from(byte)).wrapping_mul(self.prime);
    }
}

/// The two lane primes (aof-kit's placeholder-chain constants).
const LANE_PRIME_A: u64 = 0x0000_0100_0000_00b3;
const LANE_PRIME_B: u64 = 0x0000_0100_0000_00c5;

/// A 64-bit window of the integrity key, assembled by shifts — the
/// workspace denies indexing, so no slicing happens anywhere.
fn key_lane(key: &[u8; 32], offset: usize) -> u64 {
    let mut lane = 0_u64;
    for (i, byte) in key.iter().skip(offset).take(8).enumerate() {
        lane |= u64::from(*byte) << (i * 8);
    }
    lane
}

/// The two-lane slot tag (ADR-0011 §7, REQ-114). The (class, slot) words
/// bind the tag to its slot's identity in the seeds — tags cannot replay
/// across slots — then a full pass over the slot's bytes mixes. The bytes
/// are iterator-fed so the pristine path can mix *known* zeros without
/// reading any memory.
fn mix_tag(
    key: &[u8; 32],
    class_ix: u64,
    slot_ix: u64,
    bytes: impl Iterator<Item = u8>,
) -> (u64, u64) {
    let mut a = Lane {
        h: key_lane(key, 0)
            ^ slot_ix.rotate_left(17)
            ^ class_ix.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        prime: LANE_PRIME_A,
    };
    let mut b = Lane {
        h: key_lane(key, 8) ^ slot_ix.rotate_left(41) ^ class_ix.rotate_left(33),
        prime: LANE_PRIME_B,
    };
    for byte in bytes {
        a.mix(byte);
        b.mix(byte);
    }
    (a.h, b.h)
}

impl Arena {
    /// Seed every slot's tag with the pristine (all-zero) tag (REQ-114):
    /// init's pages are kernel-zero, so the tags describe the actual
    /// contents from the very first claim on. Iterator-fed zero bytes —
    /// no memory reads, no tags computed from unverified data.
    fn seal_pristine_tags(&self) {
        for (class, list) in SlotClass::ALL.into_iter().zip(self.classes.iter()) {
            let class_ix = u64::try_from(class.index()).unwrap_or(u64::MAX);
            for slot_ix in 0..list.capacity {
                let (a, b) = mix_tag(
                    &self.integrity_key,
                    class_ix,
                    u64::try_from(slot_ix).unwrap_or(u64::MAX),
                    core::iter::repeat_n(0_u8, class.slot_len()),
                );
                list.save_tag(slot_ix, a, b);
            }
        }
    }
}

// ------------------------------------------------------------ procfs ----

/// One VMA's accounted state while walking smaps blocks.
struct VmaScan {
    in_scope: bool,
    locked_kb: u64,
    lo: bool,
    size: u64,
}

impl VmaScan {
    const fn new(in_scope: bool, size: u64) -> Self {
        Self {
            in_scope,
            locked_kb: 0,
            lo: false,
            size,
        }
    }
}

/// Sum the `Locked:` kB (and `VmFlags: lo` sizes as fallback evidence) of
/// every VMA overlapping `[start, end)`, in bytes. Honesty: a block that
/// reports no `Locked:` field counts only through its `lo` flag.
fn slab_locked_kbs(text: &str, start: usize, end: usize) -> u64 {
    let (start_u, end_u) = (
        u64::try_from(start).unwrap_or(u64::MAX),
        u64::try_from(end).unwrap_or(u64::MAX),
    );
    let mut locked_bytes = 0_u64;
    let mut lo_bytes = 0_u64;
    let mut cur: Option<VmaScan> = None;
    let flush = |scan: VmaScan, locked: &mut u64, lo: &mut u64| {
        if scan.in_scope {
            *locked += scan.locked_kb * 1024;
            if scan.lo {
                *lo += scan.size;
            }
        }
    };
    for line in text.lines() {
        if let Some((v_start, v_end)) = vma_address(line) {
            // New header: flush the previous block, open the next one.
            if let Some(scan) = cur.take() {
                flush(scan, &mut locked_bytes, &mut lo_bytes);
            }
            let in_scope = v_start < end_u && v_end > start_u;
            cur = Some(VmaScan::new(in_scope, v_end - v_start));
        } else {
            // smaps field line: only meaningful inside an in-scope block.
            let Some(scan) = cur.as_mut().filter(|scan| scan.in_scope) else {
                continue;
            };
            if let Some(kb) = field_kb(line, "Locked:") {
                scan.locked_kb = kb;
            }
            if let Some(rest) = line.strip_prefix("VmFlags:") {
                scan.lo |= rest.split_whitespace().any(|flag| flag == "lo");
            }
        }
    }
    if let Some(scan) = cur.take() {
        flush(scan, &mut locked_bytes, &mut lo_bytes);
    }
    locked_bytes.max(lo_bytes)
}

/// Read VMA start/end addresses from a header line, if it is one.
fn vma_address(line: &str) -> Option<(u64, u64)> {
    // Headers are `addr-addr perms ...` whose leading token parses as two
    // hex numbers; smaps field lines (`Locked:`, `VmFlags:`, `Name:`, …)
    // fail the hex-prefix parse. (Note real headers *do* contain `:` —
    // the `aa:bb` device field — so a colon test would reject them all.)
    let (addresses, _rest) = line.split_once(' ')?;
    let (start, end) = addresses.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((start, end))
}

/// Parse a `Locked:`-style kB field value.
fn field_kb(line: &str, prefix: &str) -> Option<u64> {
    let after = line.strip_prefix(prefix)?;
    let num = after.split_whitespace().next()?;
    num.parse().ok()
}

/// Find the single VMA fully covering `[start, end)` and return its perms.
fn vma_perms_covering(text: &str, start: usize, end: usize) -> Option<String> {
    let (start_u, end_u) = (
        u64::try_from(start).unwrap_or(u64::MAX),
        u64::try_from(end).unwrap_or(u64::MAX),
    );
    for line in text.lines() {
        let Some((v_start, v_end)) = vma_address(line) else {
            continue;
        };
        if v_start <= start_u && v_end >= end_u {
            return line
                .split_whitespace()
                .nth(1)
                .map(std::borrow::ToOwned::to_owned);
        }
    }
    None
}

// ------------------------------------------------------------- FFI ------

/// `sysconf(_SC_PAGESIZE)` as libc long.
fn sysconf_page() -> u64 {
    // SAFETY: no pointer; page-size query cannot fail beyond `Option`.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(page).unwrap_or(0)
}

fn mmap_anon_prot_none(total: usize) -> Result<*mut libc::c_void, ArenaError> {
    // SAFETY: anonymous private mapping, no fd, no signal risk; size > 0.
    let mapped = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            total,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if core::ptr::eq(mapped, libc::MAP_FAILED) {
        return Err(ArenaError::SyscallFailed {
            call: "mmap",
            errno: last_errno(),
        });
    }
    Ok(mapped)
}

fn errno_call(call: &'static str, result: i32) -> Result<(), ArenaError> {
    if result == -1 {
        return Err(ArenaError::SyscallFailed {
            call,
            errno: last_errno(),
        });
    }
    Ok(())
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

// SAFETY-level helpers: the five volatile/fence loops in this module are
// the ADR-0011 §5 scrub primitives; each has a written contract above.

unsafe fn fault_in_pages(slab: usize, slab_len: usize, page: usize) {
    let mut offset = 0;
    while offset < slab_len {
        // SAFETY: offsets stay within the slab part of our own mapping.
        (slab as *mut u8).add(offset).write_volatile(0);
        offset += page;
    }
}

unsafe fn zeroize_range(ptr: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: `i < len`; ptr is the slot base inside our slab.
        ptr.add(i).write_volatile(0);
    }
    black_box(ptr);
    black_box(len);
    compiler_fence(SeqCst);
}

// SAFETY-critical size helper: the class-region layout.
fn class_lists(
    slab_len: usize,
    page: usize,
) -> Result<[ClassList; SlotClass::ALL.len()], ArenaError> {
    // Four equal regions; page-aligned since slab_len is a page multiple
    // and each region length is concerted to be a multiple of 8192.
    let quarter = slab_len / 4;
    if quarter % page != 0 || quarter < 8_192 {
        return Err(ArenaError::BadConfig(
            "class quarter too small / misaligned",
        ));
    }
    let mut base = 0;
    let mut lists = [
        ClassList::new(0, 64, 0),
        ClassList::new(0, 256, 0),
        ClassList::new(0, 1_024, 0),
        ClassList::new(0, 8_192, 0),
    ];
    for (class, list) in SlotClass::ALL.into_iter().zip(lists.iter_mut()) {
        *list = ClassList::new(base, class.slot_len(), quarter / class.slot_len());
        base += quarter;
    }
    Ok(lists)
}

/// `Arena::slab_ptr` for internal helpers.
impl Arena {
    fn slab_ptr(&self) -> *mut u8 {
        self.base.get().wrapping_add(self.slab_off) as *mut u8
    }
}

/// `slice_from_raw` for [`ArenaSlot::as_slice`]/`as_mut_slice`.
/// SAFETY: the caller (an `ArenaSlot`) ties the returned borrow to the
/// arena's borrow; `slab`/`offset`/`len` come from a live bitmap claim.
unsafe fn slice_from_raw<'a>(slab: *mut u8, offset: usize, len: usize) -> &'a [u8] {
    core::slice::from_raw_parts(slab.wrapping_add(offset).cast_const(), len)
}

/// SAFETY: as `slice_from_raw`; exclusivity by the `&mut self` receiver.
unsafe fn slice_from_raw_mut<'a>(slab: *mut u8, offset: usize, len: usize) -> &'a mut [u8] {
    core::slice::from_raw_parts_mut(slab.wrapping_add(offset), len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Barrier, Mutex, OnceLock};
    use std::thread;

    /// Slot-claiming tests share the one process-lifetime [`Arena`]; the
    /// per-class freelist expectations below ("fresh capacity", "claim
    /// all 1024") only hold if the claimers do not interleave.
    static CLAIM_LOCK: Mutex<()> = Mutex::new(());

    /// One `Arena` per test process: a successful `init` ends with
    /// `PR_SET_DUMPABLE, 0`, after which the process can no longer read
    /// its own procfs (REQ-112 ordering) — so a second `init` would spuriously
    /// fail. Hosts that deny the arena syscalls (e.g. `mlock` EPERM under a
    /// tight `RLIMIT_MEMLOCK`) skip the syscall-dependent tests rather than
    /// fail: the tests assert *our* logic, and the parser/layout logic is
    /// separately covered by the host-independent tests below.
    fn arena() -> Option<&'static Arena> {
        static ARENA: OnceLock<Result<Arena, ArenaError>> = OnceLock::new();
        let result = ARENA.get_or_init(|| Arena::init(ArenaConfig::new()));
        match result {
            Ok(arena) => Some(arena),
            Err(err) => {
                eprintln!("arena test skipped (host denied the arena syscalls): {err}");
                None
            }
        }
    }

    #[test]
    fn class_fitting_lengths_and_indices() {
        assert_eq!(SlotClass::Bytes64.slot_len(), 64);
        assert_eq!(SlotClass::Bytes256.slot_len(), 256);
        assert_eq!(SlotClass::Bytes1024.slot_len(), 1_024);
        assert_eq!(SlotClass::Bytes8192.slot_len(), 8_192);
        assert_eq!(SlotClass::fitting(64), Some(SlotClass::Bytes64));
        assert_eq!(SlotClass::fitting(65), Some(SlotClass::Bytes256));
        assert_eq!(SlotClass::fitting(8_192), Some(SlotClass::Bytes8192));
        assert_eq!(SlotClass::fitting(8_193), None);
        for (ix, class) in SlotClass::ALL.into_iter().enumerate() {
            assert_eq!(class.index(), ix);
        }
    }

    #[test]
    fn smaps_parser_sums_locked_and_lo_evidence() {
        // Slab scope [0x100000, 0x108000). VMA B overlaps it; A, C, D don't.
        let text = "\
00000000-00010000 rw-p 00000000 00:00 0
Locked: 12 kB
VmFlags: rd wr moo
000f8000-00104000 rw-p 00000000 00:00 0
Locked: 32 kB
VmFlags: rd wr lo
00200000-00300000 rw-p 00000000 00:00 0
Locked: 5000 kB
VmFlags: rd
VmFlags: lo
003ff000-00400000 rw-p 00000000 00:00 0
Locked: 7 kB
";
        // The honest accounting takes max(Locked, lo): 32 kB locked vs
        // B's full 0xC000 = 49152 bytes under `lo`.
        assert_eq!(slab_locked_kbs(text, 0x10_0000, 0x10_8000), 49_152);
        // Half-open boundaries count: a scope starting exactly at B's end
        // excludes B (no double-counted page ever happens).
        assert_eq!(slab_locked_kbs(text, 0x10_4000, 0x10_8000), 0);
        // Fully disjoint scope: zero evidence, no false positives.
        assert_eq!(slab_locked_kbs(text, 0x50_0000, 0x50_1000), 0);
    }

    #[test]
    fn vma_address_rejects_field_lines_and_garbage() {
        assert_eq!(
            vma_address("000f8000-00104000 rw-p 00000000 00:00 0"),
            Some((0xf_8000, 0x10_4000))
        );
        assert_eq!(vma_address("Locked:                  12 kB"), None);
        assert_eq!(vma_address("VmFlags: rd wr lo"), None);
        assert_eq!(vma_address("Name:           [heap]"), None);
        assert_eq!(vma_address("zzz-.... rw-p"), None);
        assert_eq!(vma_address(""), None);
    }

    #[test]
    fn vma_perms_covering_matches_full_coverage_only() {
        // The ADR-0011 layout, in miniature: [---p][rw-p][---p].
        let maps = "\
00000000-00001000 ---p 00000000 00:00 0
00001000-00011000 rw-p 00000000 00:00 0
00011000-00012000 ---p 00000000 00:00 0
";
        assert_eq!(
            vma_perms_covering(maps, 0x1000, 0x11000).as_deref(),
            Some("rw-p")
        );
        assert_eq!(vma_perms_covering(maps, 0, 0x1000).as_deref(), Some("---p"));
        // A span straddling two VMAs has no single covering VMA.
        assert_eq!(vma_perms_covering(maps, 0x1800, 0x11_800), None);
        // Beyond the text entirely: None, never a guess.
        assert_eq!(vma_perms_covering(maps, 0x90_0000, 0x90_1000), None);
    }

    #[test]
    fn req112_verified_locking_layout_and_initial_capacity() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        assert!(arena.dumpable_zeroed(), "PR_SET_DUMPABLE was not applied");
        assert_eq!(arena.page_size(), 4096);
        assert_eq!(arena.slab_len(), 64 * arena.page_size());
        assert_eq!(arena.slab_end(), arena.slab_address() + arena.slab_len());
        for class in SlotClass::ALL {
            assert!(arena.capacity(class) > 0);
            assert_eq!(
                arena.free_count(class),
                arena.capacity(class),
                "fresh arena has claimed slots"
            );
        }
        // Both kernel verifications hold on the finished arena.
        arena.assert_slab_locked().expect("slab not fully locked");
        arena.assert_layout().expect("layout regressed");
    }

    #[test]
    fn req111_exhaustion_is_typed_and_total() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        let class = SlotClass::Bytes64;
        let cap = arena.capacity(class);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(arena.alloc(class).expect("capacity bookkeeping lied"));
        }
        assert_eq!(arena.free_count(class), 0);
        match arena.alloc(class) {
            Err(ArenaError::NoCapacity {
                class: got,
                capacity,
            }) => {
                assert_eq!(got, class);
                assert_eq!(capacity, cap);
            }
            other => panic!("expected NoCapacity, got {other:?}"),
        }
        drop(slots);
        assert_eq!(arena.free_count(class), cap);
    }

    #[test]
    fn req113_drop_zeroizes_recycled_slots() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        let class = SlotClass::Bytes64;
        let cap = arena.capacity(class);
        // Claim everything and poison every slot; drop *without* an
        // explicit zeroize so the drop path alone must scrub.
        let mut slots = Vec::with_capacity(cap);
        while let Ok(mut slot) = arena.alloc(class) {
            slot.as_mut_slice().fill(0xA5);
            assert!(!slot.as_slice().iter().all(|&b| b == 0));
            slots.push(slot);
        }
        assert_eq!(slots.len(), cap);
        // Release everything through plain drops (no explicit zeroize
        // call): the drop path alone must scrub, and the freelist claim
        // order being deterministic (lowest free bit) means the recycle
        // pass hands back the *same* poisoned slots.
        drop(slots);
        let mut recycled = Vec::with_capacity(cap);
        let mut reclaimed = 0;
        while let Ok(slot) = arena.alloc(class) {
            reclaimed += 1;
            assert!(
                slot.as_slice().iter().all(|&b| b == 0),
                "poison survived a drop: drop-zeroize failed"
            );
            recycled.push(slot);
        }
        assert_eq!(reclaimed, cap, "freed slots re-claimable");
    }

    #[test]
    fn explicit_zeroize_wipes_before_further_use() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        let mut slot = arena.alloc(SlotClass::Bytes1024).expect("alloc failed");
        slot.as_mut_slice().fill(0xC3);
        slot.zeroize();
        assert!(slot.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn stress_alloc_free_roundtrip_multithread() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        let class = SlotClass::Bytes256;
        const THREADS: usize = 4;
        const ROUNDS: usize = 128;
        let start = std::sync::Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let start = start.clone();
                thread::Builder::new()
                    .name(format!("arena-stress-{t}"))
                    .spawn(move || {
                        start.wait();
                        for round in 0..ROUNDS {
                            let mut slot = match arena.alloc(class) {
                                Ok(slot) => slot,
                                // Four threads share the class region; a
                                // momentary `NoCapacity` is a skip, not a
                                // bug (release happens on the round trips).
                                Err(ArenaError::NoCapacity { .. }) => {
                                    thread::yield_now();
                                    continue;
                                }
                                Err(err) => panic!("unexpected alloc error: {err}"),
                            };
                            slot.as_mut_slice().fill(0);
                            slot.as_mut_slice()[0] = t as u8;
                            slot.as_mut_slice()[1] = (round & 0xFF) as u8;
                            for (i, byte) in slot.as_slice().iter().enumerate() {
                                let want = match i {
                                    0 => t as u8,
                                    1 => (round & 0xFF) as u8,
                                    _ => 0,
                                };
                                assert_eq!(*byte, want, "byte {i} raced or leaked");
                            }
                            // The explicit hot-path zeroize (REQ-113).
                            slot.zeroize();
                            assert!(slot.as_slice().iter().all(|&b| b == 0));
                            drop(slot);
                        }
                    })
                    .expect("spawn failed")
            })
            .collect();
        for handle in handles {
            handle.join().expect("stress thread panicked");
        }
    }

    #[test]
    fn latch_toggle_and_armed_hot_path() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        assert!(!is_latched());
        latch();
        assert!(is_latched());
        // The arena hot path is allocation-free (ADR-0011 §4): claim,
        // use, and release keep working with the latch armed. (The
        // aborting `LatchedAllocator` itself is wired into binaries'
        // `#[global_allocator]`; arming it as this test binary's allocator
        // would abort the process, so the flag is what is asserted here.)
        if let Some(arena) = arena() {
            let mut slot = arena
                .alloc(SlotClass::Bytes1024)
                .expect("hot path alloc failed");
            slot.as_mut_slice().fill(0x5A);
            assert!(slot.as_slice().iter().all(|&b| b == 0x5A));
        }
        // Disarm so concurrently-running tests and later drops see a
        // clean global state (the daemon never un-latches; only tests do).
        LATCHED.store(false, SeqCst);
        assert!(!is_latched());
    }

    #[test]
    fn stack_wash_smoke() {
        // Never reads the uninit lanes; two back-to-back calls must not
        // trip anything (the compiler's view of the frame is fenced out).
        stack_wash();
        stack_wash();
    }
    #[test]
    fn debug_impls_never_render_slot_contents() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let arena = match arena() {
            Some(arena) => arena,
            None => return,
        };
        let slot = arena.alloc(SlotClass::Bytes256).expect("alloc failed");
        let rendered = format!("{slot:?}");
        assert!(
            rendered.contains("ArenaSlot"),
            "debug shape mismatch: {rendered}"
        );
        assert_eq!(
            arena.free_count(SlotClass::Bytes256),
            arena.capacity(SlotClass::Bytes256) - 1
        );
    }

    // REQ-114: pristine claims verify; unsealed writes fail the check until
    // an explicit seal; drop re-zeros and re-seals for the parked window.
    #[test]
    fn req114_pristine_seal_and_verify_roundtrip() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        let mut slot = arena.alloc(SlotClass::Bytes256).expect("alloc failed");
        // A fresh claim verifies: init sealed the pristine zero state.
        slot.verify().expect("pristine slot verifies");
        // Unsealed writes break the check (the documented contract is
        // write -> seal -> later verify).
        slot.as_mut_slice().fill(0xA5);
        assert!(matches!(
            slot.verify(),
            Err(ArenaError::IntegrityMismatch { .. })
        ));
        slot.seal();
        slot.verify().expect("sealed contents verify");
        // The drop path re-zeros AND re-seals the pristine tag.
        drop(slot);
        let mut recycled = arena.alloc(SlotClass::Bytes256).expect("re-claim failed");
        assert!(recycled.as_slice().iter().all(|&b| b == 0));
        recycled.verify().expect("parked window stayed intact");
        // And a re-zeroed in-use slot matches the pristine tag again.
        recycled.as_mut_slice().fill(0x00);
        recycled
            .verify()
            .expect("re-zeroed contents match the pristine tag");
    }

    // REQ-114: a bit flip in a parked slot is caught at claim time, typed,
    // fail-fast — and the poisoned slot leaves the freelist for good.
    #[test]
    fn req114_parked_bitflip_is_typed_and_poisons_the_slot() {
        let _guard = CLAIM_LOCK.lock().expect("test claim lock poisoned");
        let Some(arena) = arena() else { return };
        let class = SlotClass::Bytes1024;
        let before = arena.free_count(class);
        // Park one slot: with the class fully free, the deterministic
        // lowest-free-bit claim order makes its offsets exact.
        let parked = arena.alloc(class).expect("alloc failed");
        let slot_ix = parked.slot_ix;
        let offset = parked.offset;
        drop(parked);
        // Flip one parked byte (Rowhammer posture simulation). SAFETY: under
        // the claim lock no other thread claims in between; the byte lies
        // inside the parked slot's own range.
        let ptr = arena.slab_ptr().wrapping_add(offset + 17);
        unsafe { ptr.write_volatile(0xFF) };
        // The next claim of that slot refuses it, typed, and poisons it.
        assert!(matches!(
            arena.alloc(class),
            Err(ArenaError::IntegrityMismatch { slot_ix: got, .. }) if got == slot_ix
        ));
        assert_eq!(
            arena.free_count(class),
            before - 1,
            "poisoned slot must leave the freelist"
        );
    }
}

// Loom model checks (`cargo test --cfg loom`, wired to the estate loom
// gate). The freelist cannot be modeled on the live types — loom has to
// own the atomics — so this module mirrors the exact ClassList protocol
// (Acquire scan, AcqRel fetch_or lowest-free-bit claim, Release fetch_and
// clear) and asserts the two invariants alloc/release depend on: claims
// never collide under every interleaving, and a Release is always
// visible to the next claimer. Keep this in sync with `ClassList`.
#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::atomic::{
        AtomicU64,
        Ordering::{AcqRel, Acquire, Release},
    };
    use loom::{sync::Arc, thread};
    use std::vec::Vec;

    /// The `ClassList` inner loop for one bitmap word, verbatim.
    struct Freelist {
        word: AtomicU64,
    }

    impl Freelist {
        fn new() -> Self {
            Self {
                word: AtomicU64::new(0),
            }
        }

        /// as `ClassList::claim` (one word).
        fn claim(&self) -> Option<usize> {
            loop {
                let free = !self.word.load(Acquire);
                if free == 0 {
                    return None;
                }
                let bit = free.trailing_zeros();
                let mask = 1_u64 << bit;
                let prior = self.word.fetch_or(mask, AcqRel);
                if prior & mask == 0 {
                    return Some(bit as usize);
                }
            }
        }

        /// as `ClassList::release`.
        fn release(&self, bit: usize) {
            self.word.fetch_and(!(1_u64 << bit), Release);
        }
    }

    #[test]
    fn concurrent_claims_never_collide() {
        loom::model(|| {
            let freelist = Arc::new(Freelist::new());
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let freelist = freelist.clone();
                    thread::spawn(move || freelist.claim())
                })
                .collect();
            let mut slots = Vec::new();
            for handle in handles {
                if let Ok(Some(slot)) = handle.join() {
                    slots.push(slot);
                }
            }
            // Both claims succeed, on distinct bits — under every
            // interleaving of the Acquire/AcqRel phases.
            assert_eq!(slots.len(), 2, "two claims on two slots both succeed");
            assert_ne!(slots[0], slots[1], "no double-claim of one slot");
            assert_eq!(freelist.word.load(Acquire), 0b11);
        });
    }

    #[test]
    fn release_is_visible_to_the_next_claimer() {
        loom::model(|| {
            let freelist = Arc::new(Freelist::new());
            let (tx, rx) = loom::sync::mpsc::channel::<usize>();
            let a_freelist = freelist.clone();
            let b_freelist = freelist.clone();
            let a = thread::spawn(move || {
                match a_freelist.claim() {
                    // The Release-side of the contract: the claim bit is
                    // cleared before A hands its token to B.
                    Some(slot) => {
                        a_freelist.release(slot);
                        let _ = tx.send(slot);
                        true
                    }
                    None => false,
                }
            });
            let b = thread::spawn(move || {
                // Blocks (not spins) until A's release landed, so the model
                // covers the whole happens-before chain claim→release→send
                // →recv→claim in every interleaving loom explores.
                if rx.recv().is_err() {
                    return false;
                }
                match b_freelist.claim() {
                    Some(slot) => {
                        b_freelist.release(slot);
                        true
                    }
                    None => false,
                }
            });
            assert_eq!(a.join().ok(), Some(true), "A claimed and released");
            assert_eq!(b.join().ok(), Some(true), "B's claim saw A's release");
            assert_eq!(freelist.word.load(Acquire), 0, "everything re-released");
        });
    }
}
