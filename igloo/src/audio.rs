#![allow(dead_code)]

use std::io::Cursor;
use std::sync::mpsc::{Sender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, Stream, StreamConfig};

/// Mono sample rate used for recording. 8 kHz is "telephone-quality" speech;
/// combined with µ-law (G.711) byte encoding it yields 8 KB/s on the wire —
/// a quarter of the previous 16-bit PCM at 16 kHz.
const TARGET_SAMPLE_RATE: u32 = 8_000;

/// Hard cap on a single recording. Enforced in `Recorder::stop` as
/// defense-in-depth; the UI also auto-stops the recorder when this elapses.
pub const MAX_VOICE_DURATION_MS: u32 = 10_000;

/// Active recording. Drop the recorder (or call `stop`) to finalize.
pub struct Recorder {
    inner: Arc<Mutex<RecorderInner>>,
    /// `Stream` is `!Send` on macOS, so we keep it on the same thread the
    /// caller built it on. The Dioxus desktop runtime calls our event handlers
    /// from the main thread; that's what we rely on here.
    _stream: Stream,
    started: Instant,
    input_sample_rate: u32,
    input_channels: u16,
}

struct RecorderInner {
    samples: Vec<i16>,
    error: Option<String>,
}

impl Recorder {
    /// Open the default input device and start capturing. Returns an error if
    /// no input device is available or the OS denies microphone access.
    pub fn start() -> Result<Self, String> {
        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or_else(|| "no default input device".to_string())?;
        let config = device
            .default_input_config()
            .map_err(|e| format!("default input config: {e}"))?;
        let sample_rate = config.sample_rate().0;
        let channels = config.channels();
        let stream_config: StreamConfig = config.clone().into();

        let inner = Arc::new(Mutex::new(RecorderInner {
            samples: Vec::new(),
            error: None,
        }));
        let inner_for_cb = Arc::clone(&inner);
        let inner_for_err = Arc::clone(&inner);

        let err_fn = move |e: cpal::StreamError| {
            if let Ok(mut guard) = inner_for_err.lock() {
                guard.error.get_or_insert_with(|| format!("stream: {e}"));
            }
        };

        let stream = match config.sample_format() {
            SampleFormat::F32 => device
                .build_input_stream(
                    &stream_config,
                    move |data: &[f32], _| {
                        let Ok(mut guard) = inner_for_cb.lock() else {
                            return;
                        };
                        for &s in data {
                            let clamped = s.clamp(-1.0, 1.0);
                            guard.samples.push((clamped * i16::MAX as f32) as i16);
                        }
                    },
                    err_fn,
                    None,
                )
                .map_err(|e| format!("build input stream: {e}"))?,
            SampleFormat::I16 => device
                .build_input_stream(
                    &stream_config,
                    move |data: &[i16], _| {
                        let Ok(mut guard) = inner_for_cb.lock() else {
                            return;
                        };
                        guard.samples.extend_from_slice(data);
                    },
                    err_fn,
                    None,
                )
                .map_err(|e| format!("build input stream: {e}"))?,
            SampleFormat::U16 => device
                .build_input_stream(
                    &stream_config,
                    move |data: &[u16], _| {
                        let Ok(mut guard) = inner_for_cb.lock() else {
                            return;
                        };
                        for &s in data {
                            guard.samples.push(s as i32 as i16 - i16::MIN);
                        }
                    },
                    err_fn,
                    None,
                )
                .map_err(|e| format!("build input stream: {e}"))?,
            other => return Err(format!("unsupported sample format: {other:?}")),
        };

        stream.play().map_err(|e| format!("stream play: {e}"))?;

        Ok(Self {
            inner,
            _stream: stream,
            started: Instant::now(),
            input_sample_rate: sample_rate,
            input_channels: channels,
        })
    }

    pub fn elapsed_ms(&self) -> u32 {
        self.started.elapsed().as_millis().min(u32::MAX as u128) as u32
    }

    /// Stop the stream and encode the captured samples as µ-law (G.711) at
    /// `TARGET_SAMPLE_RATE` mono. Truncates to `MAX_VOICE_DURATION_MS` worth
    /// of samples as defense-in-depth in case the UI auto-stop misses.
    /// Returns `(mulaw_bytes, duration_ms)`.
    pub fn stop(self) -> Result<(Vec<u8>, u32), String> {
        let elapsed_ms = self.elapsed_ms().min(MAX_VOICE_DURATION_MS);
        // Drop the stream to stop capture; happens when `self` is dropped.
        let inner = self.inner.clone();
        let input_rate = self.input_sample_rate;
        let channels = self.input_channels;
        drop(self._stream);

        let guard = inner
            .lock()
            .map_err(|_| "recorder mutex poisoned".to_string())?;
        if let Some(err) = &guard.error {
            return Err(err.clone());
        }
        let raw = guard.samples.clone();
        drop(guard);

        let mono = downmix_to_mono(&raw, channels);
        let mut resampled = if input_rate == TARGET_SAMPLE_RATE {
            mono
        } else {
            resample_linear(&mono, input_rate, TARGET_SAMPLE_RATE)
        };

        let max_samples = (MAX_VOICE_DURATION_MS as usize) * (TARGET_SAMPLE_RATE as usize) / 1000;
        if resampled.len() > max_samples {
            resampled.truncate(max_samples);
        }

        let mulaw: Vec<u8> = resampled.into_iter().map(linear_to_mulaw).collect();
        Ok((mulaw, elapsed_ms))
    }
}

fn downmix_to_mono(interleaved: &[i16], channels: u16) -> Vec<i16> {
    if channels <= 1 {
        return interleaved.to_vec();
    }
    let ch = channels as usize;
    interleaved
        .chunks_exact(ch)
        .map(|frame| {
            let sum: i32 = frame.iter().map(|&s| s as i32).sum();
            (sum / ch as i32) as i16
        })
        .collect()
}

/// G.711 µ-law encode. Reference: ITU-T G.711 / Sun Microsystems public-domain
/// implementation. Compresses a 16-bit linear sample into one byte by way of
/// a logarithmic curve; near-imperceptible loss for speech.
fn linear_to_mulaw(sample: i16) -> u8 {
    const BIAS: i32 = 0x84;
    const CLIP: i32 = 32635;
    let mut s = sample as i32;
    let sign: u8 = if s < 0 {
        s = -s;
        0x80
    } else {
        0x00
    };
    if s > CLIP {
        s = CLIP;
    }
    s += BIAS;
    let exponent = {
        let mut e: u8 = 7;
        let mut mask: i32 = 0x4000;
        while e > 0 && (s & mask) == 0 {
            e -= 1;
            mask >>= 1;
        }
        e
    };
    let mantissa = ((s >> (exponent + 3)) & 0x0F) as u8;
    !(sign | (exponent << 4) | mantissa)
}

/// Expand µ-law bytes to a 16-bit PCM WAV blob at `TARGET_SAMPLE_RATE`,
/// suitable for handing to rodio. We synthesize the WAV in memory because
/// `hound` (and rodio's WAV decoder by extension) does not support µ-law
/// WAV format codes — but we already have hound for `Int` PCM.
fn mulaw_to_wav(mulaw: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf: Vec<u8> = Vec::with_capacity(44 + mulaw.len() * 2);
    {
        let cursor = Cursor::new(&mut buf);
        let spec = hound::WavSpec {
            channels: 1,
            sample_rate: TARGET_SAMPLE_RATE,
            bits_per_sample: 16,
            sample_format: hound::SampleFormat::Int,
        };
        let mut writer =
            hound::WavWriter::new(cursor, spec).map_err(|e| format!("wav writer: {e}"))?;
        for &b in mulaw {
            writer
                .write_sample(mulaw_to_linear(b))
                .map_err(|e| format!("wav write: {e}"))?;
        }
        writer
            .finalize()
            .map_err(|e| format!("wav finalize: {e}"))?;
    }
    Ok(buf)
}

/// G.711 µ-law decode. Inverse of `linear_to_mulaw`.
fn mulaw_to_linear(byte: u8) -> i16 {
    const BIAS: i32 = 0x84;
    let b = !byte;
    let sign = b & 0x80;
    let exponent = (b >> 4) & 0x07;
    let mantissa = (b & 0x0F) as i32;
    let mut sample = ((mantissa << 3) + BIAS) << exponent;
    sample -= BIAS;
    if sign != 0 {
        -sample as i16
    } else {
        sample as i16
    }
}

/// Trivial nearest-neighbor resampler. Voice quality at 8 kHz is fine enough
/// that we don't need a polyphase filter here; a sinc resampler can replace
/// this if voice quality becomes a concern.
fn resample_linear(input: &[i16], from: u32, to: u32) -> Vec<i16> {
    if input.is_empty() || from == to {
        return input.to_vec();
    }
    let ratio = from as f64 / to as f64;
    let out_len = ((input.len() as f64) / ratio) as usize;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let src_pos = i as f64 * ratio;
        let lo = src_pos.floor() as usize;
        let hi = (lo + 1).min(input.len() - 1);
        let frac = src_pos - lo as f64;
        let s = input[lo] as f64 * (1.0 - frac) + input[hi] as f64 * frac;
        out.push(s as i16);
    }
    out
}

/// Commands sent from the UI to the dedicated audio thread.
enum AudioCmd {
    /// Stop any current playback and start playing `bytes`. The `token`
    /// uniquely identifies this playback so we can tell ourselves apart from
    /// later requests (see watcher logic in `init_player`).
    Play { token: u64, bytes: Vec<u8> },
    /// Stop any current playback. No-op if nothing is playing.
    Stop,
}

/// Sender to the dedicated audio thread. Initialized once via `init_player`
/// from the main thread; reused for the lifetime of the process.
///
/// Wrapped in `Mutex` because `mpsc::Sender` is `Send` but not `Sync`. The
/// lock is held only for the duration of a non-blocking `send`.
static AUDIO_TX: OnceLock<Mutex<Sender<AudioCmd>>> = OnceLock::new();

/// Currently playing voice token (or `None` when nothing is playing). The
/// audio thread updates this whenever playback starts, stops, or finishes
/// naturally; subscribers re-render the UI accordingly.
static PLAYBACK_STATE: OnceLock<Arc<tokio::sync::watch::Sender<Option<u64>>>> = OnceLock::new();

/// Spawn the dedicated audio thread that owns `rodio::OutputStream` for the
/// lifetime of the process, and stash a sender to it in `AUDIO_TX`.
///
/// Why a dedicated thread: `rodio::OutputStream` wraps a `cpal::Stream`, which
/// on macOS is `!Send` and bound to the thread that created it. Building it
/// inside arbitrary tokio worker threads (as the previous `play_wav` did) left
/// playback silently broken once the worker thread was reused for other work.
/// One stable thread, one stream, no cross-thread surprises.
pub fn init_player() -> Result<(), String> {
    if AUDIO_TX.get().is_some() {
        return Ok(());
    }
    let (tx, rx) = std::sync::mpsc::channel::<AudioCmd>();
    let (state_tx, _) = tokio::sync::watch::channel::<Option<u64>>(None);
    let state_tx = Arc::new(state_tx);
    let state_for_thread = Arc::clone(&state_tx);
    let (ready_tx, ready_rx) = sync_channel::<Result<(), String>>(0);
    std::thread::Builder::new()
        .name("igloo-audio".into())
        .spawn(move || {
            let init = rodio::OutputStream::try_default().map_err(|e| format!("audio output: {e}"));
            let (_stream, handle) = match init {
                Ok(v) => {
                    let _ = ready_tx.send(Ok(()));
                    v
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let mut current: Option<Arc<rodio::Sink>> = None;
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    AudioCmd::Play { token, bytes } => {
                        let wav = match mulaw_to_wav(&bytes) {
                            Ok(w) => w,
                            Err(e) => {
                                eprintln!("igloo-audio: mulaw->wav: {e}");
                                continue;
                            }
                        };
                        let new_sink = match rodio::Sink::try_new(&handle) {
                            Ok(s) => Arc::new(s),
                            Err(e) => {
                                eprintln!("igloo-audio: sink: {e}");
                                continue;
                            }
                        };
                        let decoder = match rodio::Decoder::new(Cursor::new(wav)) {
                            Ok(d) => d,
                            Err(e) => {
                                eprintln!("igloo-audio: decode: {e}");
                                continue;
                            }
                        };
                        new_sink.append(decoder);
                        // Publish the new token *before* stopping the old
                        // sink. The old sink's watcher will wake from
                        // `sleep_until_end`, see the published token no
                        // longer matches its own, and bail without clearing
                        // — so the UI never sees a spurious "stopped" blip
                        // mid-handoff.
                        let _ = state_for_thread.send_replace(Some(token));
                        if let Some(prev) = current.take() {
                            prev.stop();
                        }
                        current = Some(Arc::clone(&new_sink));
                        let watcher_state = Arc::clone(&state_for_thread);
                        std::thread::spawn(move || {
                            new_sink.sleep_until_end();
                            if *watcher_state.borrow() == Some(token) {
                                let _ = watcher_state.send_replace(None);
                            }
                        });
                    }
                    AudioCmd::Stop => {
                        if let Some(prev) = current.take() {
                            prev.stop();
                        }
                        let _ = state_for_thread.send_replace(None);
                    }
                }
            }
        })
        .map_err(|e| format!("spawn audio thread: {e}"))?;
    ready_rx
        .recv()
        .map_err(|_| "audio thread died before init".to_string())??;
    AUDIO_TX
        .set(Mutex::new(tx))
        .map_err(|_| "audio player already initialized".to_string())?;
    PLAYBACK_STATE
        .set(state_tx)
        .map_err(|_| "audio player already initialized".to_string())?;
    Ok(())
}

/// Submit WAV bytes to the dedicated audio thread for playback. Returns
/// immediately; actual playback happens asynchronously. Stops any current
/// playback before starting the new one — only one voice plays at a time.
pub fn play_voice(token: u64, bytes: Vec<u8>) -> Result<(), String> {
    let lock = AUDIO_TX
        .get()
        .ok_or_else(|| "audio player not initialized".to_string())?;
    let tx = lock
        .lock()
        .map_err(|_| "audio sender poisoned".to_string())?;
    tx.send(AudioCmd::Play { token, bytes })
        .map_err(|_| "audio thread closed".to_string())
}

/// Stop the currently playing voice (no-op if nothing is playing).
pub fn stop_voice() -> Result<(), String> {
    let lock = AUDIO_TX
        .get()
        .ok_or_else(|| "audio player not initialized".to_string())?;
    let tx = lock
        .lock()
        .map_err(|_| "audio sender poisoned".to_string())?;
    tx.send(AudioCmd::Stop)
        .map_err(|_| "audio thread closed".to_string())
}

/// Subscribe to playback state. Receivers see `Some(token)` while that token
/// is playing and `None` when nothing is playing.
pub fn subscribe_playback() -> Option<tokio::sync::watch::Receiver<Option<u64>>> {
    PLAYBACK_STATE.get().map(|s| s.subscribe())
}

/// Allocate a fresh playback token. Each call to `play_voice` should pass a
/// unique token so the watcher can tell its playback apart from later ones.
pub fn next_token() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Ensure the process has the `RECORD_AUDIO` permission before attempting to
/// open a microphone stream.
///
/// On Android (API ≥ 23), dangerous permissions must be requested at runtime —
/// declaring them in `AndroidManifest.xml` is not enough. This function checks
/// the current grant status and, if the permission is missing, launches the
/// system dialog. The dialog result comes back asynchronously, so the caller
/// must return and wait for the user to grant access before re-trying.
///
/// Returns `Ok(true)` if recording can proceed immediately, `Ok(false)` if the
/// permission dialog was launched (try again after the user grants), or `Err`
/// if the JVM or a JNI call is unavailable.
///
/// On non-Android targets this is a no-op that always returns `Ok(true)`.
#[cfg(target_os = "android")]
pub fn ensure_audio_permission() -> Result<bool, String> {
    use jni::{
        JavaVM,
        objects::{JObject, JValue},
    };

    // SAFETY: The Dioxus Android runtime initialises ndk-context before any
    // Rust event handler can fire (the Activity must be ready before the
    // WebView can render the UI). The vm / context pointers are stable for the
    // lifetime of the process.
    let ctx = unsafe { ndk_context::android_context() };
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("JavaVM::from_raw: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("JNI attach: {e}"))?;

    let activity = unsafe { JObject::from_raw(ctx.context().cast()) };

    // API < 23: dangerous permissions are granted at install time via the manifest.
    let sdk_int: i32 = env
        .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
        .and_then(|v| v.i())
        .unwrap_or(0);
    if sdk_int < 23 {
        return Ok(true);
    }

    let perm = env
        .new_string("android.permission.RECORD_AUDIO")
        .map_err(|e| format!("new_string: {e}"))?;

    // checkSelfPermission returns 0 (PERMISSION_GRANTED) or -1 (PERMISSION_DENIED).
    let status: i32 = env
        .call_method(
            &activity,
            "checkSelfPermission",
            "(Ljava/lang/String;)I",
            &[JValue::Object(perm.as_ref())],
        )
        .and_then(|v| v.i())
        .unwrap_or(-1);

    if status == 0 {
        return Ok(true);
    }

    // Not granted — show the system dialog. The grant result arrives via
    // onRequestPermissionsResult; the user must tap Record again afterwards.
    let string_class = env
        .find_class("java/lang/String")
        .map_err(|e| format!("find_class: {e}"))?;
    let perms_arr = env
        .new_object_array(1, string_class, AsRef::<JObject>::as_ref(&perm))
        .map_err(|e| format!("new_object_array: {e}"))?;
    env.call_method(
        &activity,
        "requestPermissions",
        "([Ljava/lang/String;I)V",
        &[JValue::Object(&*perms_arr), JValue::Int(1001)],
    )
    .map_err(|e| format!("requestPermissions: {e}"))?;

    Ok(false)
}

#[cfg(not(target_os = "android"))]
pub fn ensure_audio_permission() -> Result<bool, String> {
    Ok(true)
}
