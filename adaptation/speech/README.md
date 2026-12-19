# Offline dictation

The speech button of the on-screen keyboard (patches 0006 to 0008 in `../shell/osk-patches-stevia`) talks to a
small service on the phone. Nothing is sent anywhere and nothing said is logged or kept.

| File | What it is |
|---|---|
| `sfduo-speech` | the service: vosk-server's WebSocket protocol, Python without extra packages |
| `sfduo-speech.socket`, `.service` | systemd user units: started by the keyboard's first connection to 127.0.0.1:2700; the service cannot open an internet socket |
| `test-speech` | tests of the protocol, with a fake recogniser |
| `bench-speech` | speed, memory and word errors of a recogniser on recorded clips |

The recogniser is loaded by the first audio and ended after 2 quiet minutes. It is not part of this repository:
`libvosk.so` from the Vosk 0.3.45 aarch64 wheel and an English Vosk model, unpacked as
`/userdata/sfduo-speech/vosk/libvosk.so` and `/userdata/sfduo-speech/vosk/model/`.
`SFDUO_SPEECH_ENGINE=whisper` uses `whisper-cli` instead, with `whisper/model.bin`.

Without the service the button stays hidden.
