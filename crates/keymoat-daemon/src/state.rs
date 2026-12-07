//! The durable vault state log (ADR-0013 §4–5, REQ-502/503).
//!
//! One file per daemon vault state, carrying `aof-kit` frame semantics
//! over real files:
//!
//! - **Fixed shape, nothing to leak (ADR-0013 §1/§2).** The file is
//!   *preallocated* to `SALT_REGION + max_frames * FRAME_LEN` once at
//!   creation, so its size never travels with its content. No magic
//!   bytes: the first `SALT_REGION` bytes are the random 32-byte file
//!   salt (ADR-0013 §2's "one random file salt, stored once"), bound
//!   into every frame's MAC chain through the codec's salt input. With
//!   the placeholder cipher the unwritten space reads as zeros (the
//!   honestly-documented posture; the XChaCha20-Poly1305 vendoring
//!   fills it with keystream noise without changing any frame format).
//! - **Appends `fsync` (§4).** Durability calls follow the ADR word —
//!   the full `fsync`, not the incidental advantage of `fdatasync`.
//! - **Recovery is at open, never sloppily late (§3).** The open scan
//!   carries the torn tail as *absent*: the physical file keeps its
//!   full (or its fs-crash-shrunken) shape, the region beyond the
//!   authentic prefix is simply ignored and overwritten by the next
//!   append, so counters resume from the authentic prefix exactly once
//!   and are never reused (REQ-404 at the file layer).
//!   A file shorter than the salt region never took root — typed
//!   [`StateError::NotInitialized`], not silence.
//!   A caller *declaring* a shape intent ([`StateLog::open_shaped`])
//!   hands the recovery its ground truth: a crash-shrunken (or
//!   previously smaller) frame space re-extends to the intent — zeros
//!   are the absent region — while a file larger than the intent is a
//!   typed shape refusal rather than hidden authentic frames.
//! - **Compaction is a full copy (§5).** Compaction re-emits every
//!   authentic payload into a fresh fixed-shape temp file (fsync'd),
//!   then `rename`s it over the live log, then `fsync`s the parent
//!   directory. A kill between any two steps leaves either the
//!   complete old file or the complete new file — never a blend, never
//!   a half-built temp left looking real.
//!
//! Every operation is typed ([`StateError`]), never a panic (REQ-504).

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aof_kit::{Framing, FramingError, SALT_LEN};
use thiserror::Error;

/// The production frame shape (ADR-0013 §1: 4 KiB frames).
const CODEC: Framing<4096> = Framing::new();

/// Frame length this log carries (the codec's `FRAME_LEN`).
const FRAME_LEN: usize = 4096;

/// MAC length (mirror of the codec's — `aof-kit::MAC_LEN`).
const MAC_LEN: usize = 16;

/// The salt region: bytes `[0..32)` hold the random file salt; frames
/// follow from that offset.
const SALT_REGION: usize = SALT_LEN;

/// Frame-count cap (the daemon state is small; a caller offering more
/// is a configuration decision, typed — never a silent giant sparse
/// file).
pub const MAX_FRAMES: usize = 1_024;

/// Errors surfaced by the state log (typed, total — REQ-504).
#[derive(Debug, Error)]
pub enum StateError {
    /// File-system refusal — open, read, write, sync, rename.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Framing errors pass through with their exact identity (epoch
    /// mismatch, chain corruption, misaligned shape).
    #[error(transparent)]
    Framing(#[from] FramingError),
    /// The offered payload exceeds one frame's body.
    #[error("payload of {need} bytes exceeds the {have}-byte frame body")]
    PayloadTooLarge {
        /// Payload length that was offered.
        need: usize,
        /// The frame body's own capacity.
        have: usize,
    },
    /// The appender reached the file's fixed frame count. Compaction is
    /// the daemon's typed next event — never a silent overwrite or wrap
    /// (REQ-502).
    #[error("log is full: {0} frames fixed at creation")]
    Full(usize),
    /// Creation that offers zero frames or more than [`MAX_FRAMES`].
    #[error("frame count of {offered} outside the 1..={} bound", MAX_FRAMES)]
    ShapeOutsideBound {
        /// Frame count that was offered at creation.
        offered: usize,
    },
    /// A compaction temp path already exists — a previous crashed
    /// compaction is surfaced to the caller who decides, never silently
    /// overwritten (§5's "compacted output goes to a *fixed*-size temp
    /// file" contract).
    #[error("compaction temp already exists: {0:?}")]
    TempExists(PathBuf),
    /// The file is shorter than the salt region — creation never took
    /// root (a crash between create and preallocation). The honest
    /// answer is typed, and re-creating is surfaced to the caller.
    #[error("state file not initialized (shorter than the salt region)")]
    NotInitialized,
    /// A verified frame lost its payload span — a shape bug, typed
    /// loudly rather than guessed around.
    #[error("verified frame carries no payload span")]
    FrameShape,
    /// The file's frame space disagrees with the caller's declared
    /// shape intent ([`StateLog::open_shaped`]): an intent below the
    /// file's bytes would hide authentic frames behind the recovery —
    /// refused, the caller decides. (Re-extension in the other
    /// direction is the *point* of the intent: the operator config is
    /// the shape's ground truth, never the damaged file length.)
    #[error(
        "state shape mismatches the declared intent: the log holds {actual} frames, the intent is {intent}"
    )]
    ShapeIntent {
        /// The caller's declared frame count.
        intent: usize,
        /// The frame count the file's bytes hold today.
        actual: usize,
    },
}

/// The file's fixed total byte shape (salt region + frame space).
fn shaped_len(max_frames: usize) -> usize {
    SALT_REGION + max_frames * FRAME_LEN
}

/// usize → u64 offset (infallible in practice; totals stay honest).
fn offset_u64(offset: usize) -> u64 {
    u64::try_from(offset).unwrap_or(u64::MAX)
}

/// Seek + write-all at a byte offset in one file.
fn write_at(file: &mut File, offset: u64, buf: &[u8]) -> Result<(), StateError> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)?;
    Ok(())
}

/// Seek + read-all at a byte offset in one file.
fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<(), StateError> {
    let mut handle = file;
    handle.seek(SeekFrom::Start(offset))?;
    handle.read_exact(buf)?;
    Ok(())
}

/// A durable, frame-aligned vault state log over one file.
pub struct StateLog {
    path: PathBuf,
    file: File,
    salt: [u8; SALT_LEN],
    /// Frames the authentic prefix holds — `append`'s counter and
    /// replay's iteration bound.
    authentic: usize,
    prev_mac: Option<aof_kit::Mac>,
    /// The first chain-broken frame's index, typed at open (§3's honest
    /// total parser: the authentic prefix stands, the suffix from there
    /// is untrusted noise until compaction rebuilds it).
    first_broken: Option<usize>,
    /// Whether a chain-break frame observed writes (non-zero bytes) —
    /// a genuine torn tail, as opposed to the preallocated never-
    /// written zero region (which reads as silent absent frames).
    torn: bool,
    /// The frame space the file's current length holds (floor division).
    /// [`StateLog::create`] preallocates the full shape, and plain
    /// [`StateLog::open`] derives this from the file's *current* length
    /// (so a crash-shrunken file opens short, and only compaction can
    /// rebuild a shape); [`StateLog::open_shaped`] recovers the
    /// caller's declared intent instead — the absent region re-extends
    /// with zeros and appends resume against the full shape.
    frames_present: usize,
}

impl StateLog {
    /// Create a fresh state file (never overwrites): salt written,
    /// shape preallocated, whole file fsynced — every observable
    /// invariant holds before the first payload lands. The preallocation
    /// also fixes the file size for its whole life (ADR-0013 §1: size
    /// must not travel with content).
    ///
    /// # Errors
    ///
    /// Typed [`StateError`]; an existing path is refused (the caller
    /// decides), and a frame count outside `1..=[MAX_FRAMES]` is
    /// [`StateError::ShapeOutsideBound`].
    pub fn create(
        path: &Path,
        salt: [u8; SALT_LEN],
        max_frames: usize,
    ) -> Result<Self, StateError> {
        if max_frames == 0 || max_frames > MAX_FRAMES {
            return Err(StateError::ShapeOutsideBound {
                offered: max_frames,
            });
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        write_at(&mut file, 0, &salt)?;
        file.set_len(offset_u64(shaped_len(max_frames)))?;
        file.sync_all()?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            salt,
            authentic: 0,
            prev_mac: None,
            first_broken: None,
            torn: false,
            frames_present: max_frames,
        })
    }

    /// Open an existing state file: recover the chain, carry the torn
    /// tail as absent, resume counters from the authentic prefix.
    ///
    /// # Errors
    ///
    /// Typed [`StateError`]; chain breaks reproduce the codec's honest
    /// identity — an epoch/head failure is [`FramingError::EpochMismatch`]
    /// (fail closed: the caller decides), a mid-log corruption is
    /// [`FramingError::CorruptFrame`].
    pub fn open(path: &Path) -> Result<Self, StateError> {
        Self::open_inner(path, None)
    }

    /// Open with a declared shape intent (the operator's frame-budget
    /// config — the same constant [`StateLog::create`] took). The file's
    /// frame space recovers to the intent: a crash-shrunken (or
    /// previously smaller) shape re-extends with zeros — the authentic
    /// prefix and the absent region's semantics are unchanged — and a
    /// file *larger* than the intent is a typed rejection, never a
    /// truncation of authentic frames (the caller decides).
    ///
    /// # Errors
    ///
    /// Typed [`StateError`]: the same scan identities as [`open`], the
    /// creation bounds on the intent ([`StateError::ShapeOutsideBound`]),
    /// and [`StateError::ShapeIntent`] for a file beyond the intent.
    pub fn open_shaped(path: &Path, max_frames: usize) -> Result<Self, StateError> {
        Self::open_inner(path, Some(max_frames))
    }

    fn open_inner(path: &Path, intent: Option<usize>) -> Result<Self, StateError> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut file_len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
        if file_len < SALT_REGION {
            return Err(StateError::NotInitialized);
        }
        if let Some(max_frames) = intent {
            if max_frames == 0 || max_frames > MAX_FRAMES {
                return Err(StateError::ShapeOutsideBound {
                    offered: max_frames,
                });
            }
            let intended = shaped_len(max_frames);
            if file_len > intended {
                return Err(StateError::ShapeIntent {
                    intent: max_frames,
                    actual: (file_len - SALT_REGION) / FRAME_LEN,
                });
            }
            if file_len < intended {
                // The declared intent is the shape's ground truth, not
                // the damaged length: re-extend the absent region with
                // zeros; the authentic prefix sits untouched. No fsync
                // here — every append fsyncs its own frame, and a crash
                // before one simply re-runs this recovery at the next
                // open (recovery is at open, never sloppily late).
                file.set_len(u64::try_from(intended).unwrap_or(u64::MAX))?;
                file_len = intended;
            }
        }
        let mut salt = [0_u8; SALT_LEN];
        read_at(&file, 0, &mut salt)?;
        let frames_present = (file_len - SALT_REGION) / FRAME_LEN;

        let mut authentic = 0_usize;
        let mut prev_mac: Option<aof_kit::Mac> = None;
        let mut first_broken: Option<usize> = None;
        let mut torn = false;
        let mut frame = [0_u8; FRAME_LEN];
        while authentic < frames_present {
            let offset = SALT_REGION + authentic * FRAME_LEN;
            let () = read_at(&file, offset_u64(offset), &mut frame)?;
            if frame.iter().all(|byte| *byte == 0) {
                // The preallocated never-written region: the authentic
                // chain ends here with no break — silence is the fixed
                // shape's normal state, carried as absent (§3), never
                // an epoch or corruption event.
                break;
            }
            let counter = u64::try_from(authentic).unwrap_or(u64::MAX);
            let zeros = [0_u8; MAC_LEN];
            let prev = prev_mac.unwrap_or(zeros);
            match CODEC.verify(&frame, &salt, counter, &prev) {
                Ok(_) => {
                    // Once verified, the frame's stored tag IS its
                    // computed MAC — the next frame's chain seed.
                    let mut mac = [0_u8; MAC_LEN];
                    let Some(tag) = frame
                        .get(FRAME_LEN - MAC_LEN..FRAME_LEN)
                        .and_then(|span| <&[u8; MAC_LEN]>::try_from(span).ok())
                    else {
                        return Err(StateError::FrameShape);
                    };
                    mac.copy_from_slice(tag);
                    prev_mac = Some(mac);
                    authentic += 1;
                }
                Err(FramingError::CorruptFrame { index }) => {
                    // §3's resume posture: the authentic prefix stands;
                    // the suffix from here is untrusted. The break is
                    // recorded typed at open, never silently swallowed.
                    first_broken = Some(index);
                    torn = true;
                    break;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            file,
            salt,
            authentic,
            prev_mac,
            first_broken,
            torn,
            frames_present,
        })
    }

    /// Frames in the authentic prefix (the resume point, REQ-404 at the
    /// file layer).
    #[must_use]
    pub fn authentic(&self) -> usize {
        self.authentic
    }

    /// The file salt (a random constant, not a secret — it is
    /// authenticated-on-write, never read back protected).
    #[must_use]
    pub fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }

    /// The first chain-broken frame's index, typed at open — or `None`
    /// when the whole present chain is authentic.
    #[must_use]
    pub fn first_broken(&self) -> Option<usize> {
        self.first_broken
    }

    /// Whether a region beyond the authentic prefix carried observed
    /// writes as absent (a genuine torn tail — a mid-write crash left
    /// bytes the chain cannot authenticate; §3). The preallocated never-
    /// written zero region is NOT torn: absent silence is the shape's
    /// normal state, not a corruption event.
    #[must_use]
    pub fn torn_carried(&self) -> bool {
        self.torn
    }

    /// Seal and durably append one payload (one record per frame).
    ///
    /// On write failure mid-frame the frame lands torn; the *next*
    /// append overwrites the same counter (`authentic` never advanced),
    /// so a retried record rewrites the torn slot — no counter is ever
    /// burned (REQ-404). The file is fsynced (§4) after the payload
    /// hits.
    ///
    /// # Errors
    ///
    /// Typed [`StateError`]; a full log is the daemon's typed cue to
    /// compact, never a silent wrap.
    pub fn append(&mut self, payload: &[u8]) -> Result<usize, StateError> {
        let counter = self.authentic;
        if counter >= self.frames_present {
            return Err(StateError::Full(self.frames_present));
        }
        if payload.len() > CODEC.max_payload() {
            return Err(StateError::PayloadTooLarge {
                need: payload.len(),
                have: CODEC.max_payload(),
            });
        }
        let zeros = [0_u8; MAC_LEN];
        let prev = self.prev_mac.unwrap_or(zeros);
        let mut frame = [0_u8; FRAME_LEN];
        let counter_u64 = u64::try_from(counter).unwrap_or(u64::MAX);
        let mac = CODEC.seal(&mut frame, &self.salt, counter_u64, &prev, payload)?;
        let write_offset = SALT_REGION + counter * FRAME_LEN;
        if write_offset + FRAME_LEN > SALT_REGION + self.frames_present * FRAME_LEN {
            // Defensive only: `open_shaped` re-extends the shape before
            // any counter can reach past it, so this is unreachable in
            // every declared-intent flow — the check turns a length
            // drift into a set_len, never a torn mid-file write.
            let target = SALT_REGION + (counter + 1) * FRAME_LEN;
            self.file.set_len(offset_u64(target))?;
        }
        write_at(&mut self.file, offset_u64(write_offset), &frame)?;
        self.file.sync_all()?;
        self.authentic += 1;
        self.prev_mac = Some(mac);
        Ok(counter)
    }

    /// Rebuild every authentic payload in frame order, handing each to
    /// `sink` (which composes them across frames however it likes).
    /// Frames are read back and re-verified on the read path: what the
    /// sink receives is what the chain verified.
    ///
    /// # Errors
    ///
    /// Typed [`StateError`]; the sink itself may fail (compaction uses
    /// that) and its error aborts the replay honestly.
    pub fn replay(
        &self,
        mut sink: impl FnMut(&[u8]) -> Result<(), StateError>,
    ) -> Result<usize, StateError> {
        let mut frame = [0_u8; FRAME_LEN];
        let zeros = [0_u8; MAC_LEN];
        let mut prev_mac: Option<aof_kit::Mac> = None;
        let mut handed = 0_usize;
        while handed < self.authentic {
            let offset = SALT_REGION + handed * FRAME_LEN;
            let () = read_at(&self.file, offset_u64(offset), &mut frame)?;
            let counter = u64::try_from(handed).unwrap_or(u64::MAX);
            let prev = prev_mac.unwrap_or(zeros);
            let payload_len = CODEC.verify(&frame, &self.salt, counter, &prev)?;
            let payload = frame
                .get(2..2 + payload_len)
                .ok_or(StateError::FrameShape)?;
            sink(payload)?;
            let mut mac = [0_u8; MAC_LEN];
            let Some(tag) = frame
                .get(FRAME_LEN - MAC_LEN..FRAME_LEN)
                .and_then(|span| <&[u8; MAC_LEN]>::try_from(span).ok())
            else {
                return Err(StateError::FrameShape);
            };
            mac.copy_from_slice(tag);
            prev_mac = Some(mac);
            handed += 1;
        }
        Ok(handed)
    }

    /// Compact by copy (§5): every authentic payload is re-emitted into
    /// a fresh fixed-shape temp file under `new_salt` (a new epoch salt
    /// ⇒ fresh counters frame-0: never a same-salt counter reuse),
    /// fsynced, then `rename`d over the live log, then the parent
    /// directory is fsynced. All or nothing.
    ///
    /// # Errors
    ///
    /// Typed [`StateError`]; an existing temp path is
    /// [`StateError::TempExists`] (a previous crashed compaction is
    /// surfaced, not overwritten), and any replay/append failure sheds
    /// the temp best-effort before returning.
    pub fn compact(&mut self, temp: &Path, new_salt: [u8; SALT_LEN]) -> Result<(), StateError> {
        if temp.exists() {
            return Err(StateError::TempExists(temp.to_path_buf()));
        }
        let mut fresh = StateLog::create(temp, new_salt, self.frames_present)?;
        let outcome = self.replay(|payload| fresh.append(payload).map(|_| ()));
        match outcome {
            Ok(_) => {}
            Err(err) => {
                // Any failure sheds the temp: nothing half-real is left.
                drop(fresh);
                let _ = std::fs::remove_file(temp);
                return Err(err);
            }
        }
        fresh.file.sync_all()?;
        // §5: write + fsync, rename over the live log, then fsync the
        // *containing directory* — a crash must not resurrect the old
        // file for want of one directory entry sync.
        std::fs::rename(temp, &self.path)?;
        let Some(parent) = self.path.parent() else {
            // The containing-directory fsync is REQUIRED for the rename
            // to survive a crash (§5); an unrooted path is typed, never
            // a skipped durability step.
            return Err(StateError::Io(std::io::Error::other(
                "compacted log has no parent directory",
            )));
        };
        let dir = File::open(parent)?;
        dir.sync_all()?;
        // Re-adopt the renamed file (the old file handle is dead).
        let reopened = StateLog::open(&self.path)?;
        *self = reopened;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    // Test-only hard-stop panics carry the typed error in their message;
    // the workspace `clippy::panic` denial targets production code paths.
    #![allow(clippy::panic)]

    use super::{offset_u64, StateError, StateLog, MAX_FRAMES};
    use std::fs::OpenOptions;
    use std::io::{Seek, Write};
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "keymoat-status-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |dur| dur.as_nanos())
        ))
    }

    fn salt(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn payloads_of(log: &StateLog) -> Vec<Vec<u8>> {
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let handed = match log.replay(|span| {
            seen.push(span.to_vec());
            Ok(())
        }) {
            Ok(count) => count,
            Err(err) => panic!("replay failed: {err:?}"),
        };
        assert_eq!(handed, seen.len());
        seen
    }

    #[test]
    fn req502_create_append_reopen_recovers_exactly_and_counters_resume() {
        let path = temp_path("append-reopen");
        let mut log = StateLog::create(&path, salt(1), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"alpha")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"beta")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(log);

        let reopened = StateLog::open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(reopened.authentic(), 2);
        assert!(!reopened.torn_carried());
        let seen = payloads_of(&reopened);
        assert_eq!(seen, vec![b"alpha".to_vec(), b"beta".to_vec()]);

        // Counters continue from the authentic prefix (REQ-404).
        let mut resumed = reopened;
        let counter = resumed
            .append(b"gamma")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(counter, 2);
        drop(resumed);
        let again = StateLog::open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let seen = payloads_of(&again);
        assert_eq!(
            seen,
            vec![b"alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec()]
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn req502_torn_tail_is_carried_absent_and_its_counter_is_overwritten_not_burned() {
        let path = temp_path("torn-tail");
        let mut log = StateLog::create(&path, salt(2), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"alpha")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"beta")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(log);

        // Corrupt frame 1's chain (a mid-write crash shape): the tag
        // span is the tail of the second frame.
        let mut raw = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| panic!("reopen failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        // Frame 1's tag span (the MAC region at the tail of the frame):
        // flipping it makes frame 1 fail its chain while frame 0 stands.
        let frame_one_tag = super::SALT_REGION + super::FRAME_LEN + (super::FRAME_LEN - 16);
        let _ = raw
            .seek(std::io::SeekFrom::Start(
                u64::try_from(frame_one_tag).unwrap_or(u64::MAX),
            ))
            .map_err(|err| panic!("seek failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = raw
            .write_all(&[0xEE; 4])
            .map_err(|err| panic!("write failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(raw);

        let recovered = StateLog::open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(recovered.authentic(), 1);
        assert!(recovered.torn_carried());
        let seen = payloads_of(&recovered);
        assert_eq!(seen, vec![b"alpha".to_vec()]);

        // The next append *overwrites* counter 1 — the torn slot, never
        // a burned counter (REQ-404 at the file layer).
        let mut resuming = recovered;
        let counter = resuming
            .append(b"beta2")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(counter, 1);
        drop(resuming);
        let final_log = StateLog::open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(final_log.authentic(), 2);
        let seen = payloads_of(&final_log);
        assert_eq!(seen, vec![b"alpha".to_vec(), b"beta2".to_vec()]);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn req503_compaction_is_a_full_copy_all_or_nothing_with_a_dir_fsync() {
        let path = temp_path("compaction");
        let temp = temp_path("compaction-tmp");
        let mut log = StateLog::create(&path, salt(3), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        for word in [b"one".as_slice(), b"two", b"three"] {
            let _ = log
                .append(word)
                .map_err(|err| panic!("append failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
        }
        let new_salt = salt(9);
        log.compact(&temp, new_salt)
            .map_err(|err| panic!("compact failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));

        // The renamed file: same payloads, new salt chain — a compacted
        // log carries the live state forward under a fresh epoch.
        let after = StateLog::open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            after.salt(),
            &new_salt,
            "compacted file carries the new epoch salt"
        );
        let seen = payloads_of(&after);
        assert_eq!(
            seen,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
        );
        assert!(!std::path::Path::exists(&temp), "temp was renamed away");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn req503_temp_exists_is_typed_and_live_log_is_untouched() {
        let path = temp_path("temp-exists");
        let temp = temp_path("temp-exists-block");
        let mut log = StateLog::create(&path, salt(4), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"alpha")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        // A leftover temp from a crashed previous compaction:
        let leftover = StateLog::create(&temp, salt(4), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(leftover);
        match log.compact(&temp, salt(5)) {
            Err(StateError::TempExists(ref blocked)) => {
                assert_eq!(blocked.as_path(), temp.as_path());
            }
            Err(other) => panic!("expected TempExists, got {other:?}"),
            Ok(_) => panic!("expected TempExists, but the compaction succeeded"),
        }
        // The live log is intact and unchanged.
        let seen = payloads_of(&log);
        assert_eq!(seen, vec![b"alpha".to_vec()]);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&temp);
    }

    #[test]
    fn req502_not_initialized_and_bounds_and_full_are_typed() {
        // A crash before preallocation: the file never took root.
        let path = temp_path("not-initialized");
        let () = std::fs::write(&path, [0_u8; 8])
            .map_err(|err| panic!("write failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        match StateLog::open(&path) {
            Err(StateError::NotInitialized) => {}
            Err(other) => panic!("expected NotInitialized, got {other:?}"),
            Ok(_) => panic!("expected NotInitialized, but the log opened"),
        }
        let _ = std::fs::remove_file(&path);

        // Shape bounds are typed.
        let path = temp_path("shape-bounds");
        match StateLog::create(&path, salt(1), 0) {
            Err(StateError::ShapeOutsideBound { offered: 0 }) => {}
            Err(other) => panic!("expected ShapeOutsideBound, got {other:?}"),
            Ok(_) => panic!("expected ShapeOutsideBound, but the shape was accepted"),
        }
        match StateLog::create(&path, salt(1), MAX_FRAMES + 1) {
            Err(StateError::ShapeOutsideBound { .. }) => {}
            Err(other) => panic!("expected ShapeOutsideBound, got {other:?}"),
            Ok(_) => panic!("expected ShapeOutsideBound, but the shape was accepted"),
        }

        // The cap itself is accepted, not merely outside it refused:
        // create, append one record, and reopen under the same intent.
        // (A `>` that slipped to `>=` at either bound would refuse
        // exactly MAX_FRAMES.)
        let path = temp_path("exact-cap");
        let mut log = StateLog::create(&path, salt(1), MAX_FRAMES)
            .map_err(|err| panic!("create at cap failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"cap")
            .map_err(|err| panic!("append at cap failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(log);
        let capped = StateLog::open_shaped(&path, MAX_FRAMES)
            .map_err(|err| panic!("open_shaped at cap failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(capped.authentic(), 1);
        drop(capped);
        let _ = std::fs::remove_file(&path);

        // Full is typed — a cue to compact, never a wrap.
        let path = temp_path("full");
        let mut log = StateLog::create(&path, salt(2), 1)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = log
            .append(b"only")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        match log.append(b"would-wrap") {
            Err(StateError::Full(1)) => {}
            Err(other) => panic!("expected Full(1), got {other:?}"),
            Ok(_) => panic!("expected Full(1), but the append wrapped"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn req402_file_layer_payload_caps_are_typed() {
        let path = temp_path("payload-cap");
        let mut log = StateLog::create(&path, salt(6), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let body = super::CODEC.max_payload();
        match log.append(&vec![1_u8; body + 1]) {
            Err(StateError::PayloadTooLarge { need, have }) => {
                assert_eq!(need, body + 1);
                assert_eq!(have, body);
            }
            Err(other) => panic!("expected PayloadTooLarge, got {other:?}"),
            Ok(_) => panic!("expected PayloadTooLarge, but the payload was sealed"),
        }
        // The exact boundary holds: a full-body payload is neither
        // below nor over the cap — it must seal (a `>` drifted to `>=`
        // would refuse it).
        let counter = log
            .append(&vec![2_u8; body])
            .map_err(|err| panic!("boundary append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(counter, 0);
        match payloads_of(&log).as_slice() {
            [only] if only.len() == body && only[0] == 2 => {}
            other => panic!("boundary payload drifted: {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn req503_exhaustive_truncation_recovers_the_authentic_prefix() {
        // The file-layer analogue of aof-kit's REQ-405 enumeration: for
        // every byte offset inside the first frame, the shape (sinking
        // to that offset) still opens to exactly the authentic prefix.
        let path = temp_path("truncation-sweep");

        let frame_end = super::SALT_REGION + super::FRAME_LEN;
        for end in super::SALT_REGION..=frame_end {
            // A fresh alpha log each iteration: `set_len` truncation is
            // destructive past the shrink point, so every offset gets the
            // same fully-written writer behavior to crash-shrink from.
            let _ = std::fs::remove_file(&path);
            let mut log = StateLog::create(&path, salt(7), 4)
                .map_err(|err| panic!("create failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
            let _ = log
                .append(b"alpha")
                .map_err(|err| panic!("append failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
            drop(log);

            let shaped = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|err| panic!("open failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
            let _ = shaped
                .set_len(u64::try_from(end).unwrap_or(u64::MAX))
                .map_err(|err| panic!("set_len failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
            drop(shaped);

            let recovered = StateLog::open(&path)
                .map_err(|err| panic!("open failed at {end}: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
            // The frame-0 bytes are already on disk and fsynced, so a
            // truncation anywhere below the frame boundary recovers to
            // an empty log, and exactly at the frame boundary to the
            // full "alpha" prefix — never anything else.
            let expected = if end == frame_end { 1 } else { 0 };
            assert_eq!(
                recovered.authentic(),
                expected,
                "at offset {end}: authenticity drifted"
            );
            let seen = payloads_of(&recovered);
            assert_eq!(seen.len(), expected, "at offset {end}");
        }
        let final_recovered =
            StateLog::open(&path).unwrap_or_else(|err| panic!("open after sweep: {err:?}"));
        assert_eq!(final_recovered.authentic(), 1);
        match payloads_of(&final_recovered).as_slice() {
            [only] if only == &b"alpha".to_vec() => {}
            other => panic!("final sweep state drifted: {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    // Sanity: a mid-log corruption is typed at its exact index even at
    // the file layer (the chain, not just bit flips — REQ-403).
    #[test]
    fn req502_mid_log_corruption_is_typed_at_exact_index() {
        let path = temp_path("mid-log");
        let mut log = StateLog::create(&path, salt(8), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        for word in [b"a".as_slice(), b"b", b"c"] {
            let _ = log
                .append(word)
                .map_err(|err| panic!("append failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
        }
        drop(log);

        // Corrupt frame 2's payload region (leaving frame 1 authentic)
        // through direct file writes.
        let mut raw = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let mid_payload = super::SALT_REGION + 2 * super::FRAME_LEN + 8;
        let _ = raw
            .seek(std::io::SeekFrom::Start(offset_u64(mid_payload)))
            .map_err(|err| panic!("seek failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = raw
            .write_all(&[0x5D; 2])
            .map_err(|err| panic!("write failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(raw); // §3's resume posture at the file layer: the authentic prefix
                   // stands, the break is TYPED, and the untrusted suffix is
                   // carried as absent until compaction rebuilds it.
        let recovered = StateLog::open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(recovered.first_broken(), Some(2));
        assert_eq!(recovered.authentic(), 2);
        assert!(recovered.torn_carried());
        match payloads_of(&recovered).as_slice() {
            [first, second] if first == &b"a".to_vec() && second == &b"b".to_vec() => {}
            other => panic!("recovered payloads drifted: {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    // REQ-502's shape intent: the operator config is the frame space's
    // ground truth, never the crash-damaged file length. A shrunken
    // shape re-extends to the declared intent and appends resume
    // against the full frame space; a file larger than the intent is a
    // typed refusal, never a truncation of authentic frames.
    #[test]
    fn req502_shrunken_shape_recovers_to_the_intent_and_mismatch_is_typed() {
        let path = temp_path("shrunken-shape");
        let mut log = StateLog::create(&path, salt(6), 8)
            .map_err(|err| panic!("create failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        for word in [b"one".as_slice(), b"two", b"three"] {
            let _ = log
                .append(word)
                .map_err(|err| panic!("append failed: {err:?}"))
                .unwrap_or_else(|e| panic!("{e:?}"));
        }
        drop(log);

        // The crash's hand: sink the file into mid-frame-2 — the shape
        // a kernel can leave behind a kill mid-append.
        let raw = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = raw
            .set_len(offset_u64(super::SALT_REGION + 2 * super::FRAME_LEN + 64))
            .map_err(|err| panic!("set_len failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(raw);

        // The declared intent recovers the shape: the authentic prefix
        // stands — frame 2 itself loses its MAC tail to the shrink and
        // is carried *absent*, exactly the torn-tail semantics — and
        // appends no longer see the damaged length as their frame space.
        let recovered = StateLog::open_shaped(&path, 8)
            .map_err(|err| panic!("open_shaped failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(recovered.authentic(), 2);
        match payloads_of(&recovered).as_slice() {
            [one, two] if one == &b"one".to_vec() && two == &b"two".to_vec() => {}
            other => panic!("recovered payloads drifted: {other:?}"),
        }
        // Counters resume into the shuffled slot (REQ-404): the next
        // append lands at counter 2 and survives another reopen.
        let mut resumed = recovered;
        let counter = resumed
            .append(b"three2")
            .map_err(|err| panic!("append failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(counter, 2, "counters resume, never reuse");
        drop(resumed);
        let reopened = StateLog::open_shaped(&path, 8)
            .map_err(|err| panic!("reopen failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(reopened.authentic(), 3);

        // An intent below the file's frame space would hide authentic
        // frames behind the recovery — typed refusal, bytes untouched.
        match StateLog::open_shaped(&path, 2) {
            Err(StateError::ShapeIntent {
                intent: 2,
                actual: 8,
            }) => {}
            Err(other) => panic!("expected ShapeIntent, got {other:?}"),
            Ok(_) => panic!("expected ShapeIntent, but the open succeeded"),
        }

        // A partial frame sitting exactly at the salt-region's floor-
        // division boundary still pins `actual` — the division must be
        // over `file_len - SALT_REGION`, and ± the salt region must
        // not drift the reported frame count.
        let raw_frame_div = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| panic!("open failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let _ = raw_frame_div
            .set_len(offset_u64(
                super::SALT_REGION + 2 * super::FRAME_LEN + (super::FRAME_LEN - 63),
            ))
            .map_err(|err| panic!("set_len failed: {err:?}"))
            .unwrap_or_else(|e| panic!("{e:?}"));
        drop(raw_frame_div);
        match StateLog::open_shaped(&path, 2) {
            Err(StateError::ShapeIntent {
                intent: 2,
                actual: 2,
            }) => {}
            Err(other) => panic!("expected ShapeIntent, got {other:?}"),
            Ok(_) => panic!("expected ShapeIntent, but the open succeeded"),
        }
        // The bounds match create's: zero and over-cap are typed.
        match StateLog::open_shaped(&path, 0) {
            Err(StateError::ShapeOutsideBound { offered: 0 }) => {}
            Err(other) => panic!("expected ShapeOutsideBound, got {other:?}"),
            Ok(_) => panic!("expected ShapeOutsideBound, but the open succeeded"),
        }
        match StateLog::open_shaped(&path, super::MAX_FRAMES + 1) {
            Err(StateError::ShapeOutsideBound { offered }) if offered == super::MAX_FRAMES + 1 => {}
            Err(other) => panic!("expected ShapeOutsideBound, got {other:?}"),
            Ok(_) => panic!("expected ShapeOutsideBound, but the open succeeded"),
        }

        let _ = std::fs::remove_file(&path);
    }
}
