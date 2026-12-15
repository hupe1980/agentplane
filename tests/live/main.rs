//! Live provider tests may incur charges. Set `AGENTPLANE_LIVE=1` and the
//! provider credential, or use `just test-live` to load credentials from `.env`.
//! A custom Chat Completions server uses `CHAT_COMPLETIONS_BASE_URL` and
//! optionally `CHAT_COMPLETIONS_API_KEY`. Only the hosted router uses `HF_TOKEN`.

mod chat_completions;
mod gemini;
mod openai;
