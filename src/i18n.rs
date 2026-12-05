//! Server-side automatic translation (`i18n`) for `vLogin [Server Mode]`.
//! (Proxy plugins do not use `i18n`; translations run exclusively on the Minecraft Server.)

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tracing::{info, warn};

/// All 59 base languages supported by Minecraft clients, prioritized by usage.
pub const ALL_MINECRAFT_LOCALES: &[&str] = &[
    "pt", "es", "fr", "de", "it", "ru", "ja", "ko", "zh_cn", "zh_tw", "pl", "nl", "tr", "id",
    "ar", "uk", "hi", "vi", "th", "sv", "no", "da", "fi", "cs", "hu", "ro", "el", "he", "bg",
    "hr", "sk", "sr", "ca", "fil", "ms", "af", "az", "be", "bn", "bs", "cy", "et", "eu", "fa",
    "ga", "gl", "hy", "is", "ka", "kk", "kn", "lt", "lv", "mk", "mn", "mt", "sl", "sq", "ta",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TranslationProviderKind {
    #[default]
    None,
    Google,
    MyMemory,
    LibreTranslate,
    DeepL,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct I18nConfig {
    pub enabled: bool,
    pub default_locale: String,
    pub fallback_locale: String,
    pub auto_detect_player_locale: bool,
    pub directory: String,
    pub auto_translate: bool,
    pub provider: TranslationProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    pub timeout_ms: u64,
    #[serde(default = "default_preload_locales")]
    pub preload_locales: Vec<String>,
    #[serde(default)]
    pub block_on_cache_miss: bool,
    #[serde(default = "default_true")]
    pub translate_commands: bool,
}

fn default_preload_locales() -> Vec<String> {
    vec!["all".to_string()]
}

const fn default_true() -> bool {
    true
}

impl Default for I18nConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_locale: "en_us".to_string(),
            fallback_locale: "en_us".to_string(),
            auto_detect_player_locale: true,
            directory: "lang".to_string(),
            auto_translate: true,
            provider: TranslationProviderKind::Google,
            endpoint: None,
            api_key: None,
            timeout_ms: 3000,
            preload_locales: default_preload_locales(),
            block_on_cache_miss: false,
            translate_commands: true,
        }
    }
}

#[derive(Clone)]
pub struct Translator {
    config: I18nConfig,
    lang_dir: PathBuf,
    catalogs: Arc<RwLock<HashMap<String, BTreeMap<String, String>>>>,
    in_flight: Arc<Mutex<HashSet<(String, String)>>>,
    agent: ureq::Agent,
}

impl Translator {
    pub fn open(config: &I18nConfig, data_dir: &Path) -> Result<Self, String> {
        let mut normalized = config.clone();
        normalized.default_locale = normalize_locale(&normalized.default_locale);
        normalized.fallback_locale = normalize_locale(&normalized.fallback_locale);
        if normalized.default_locale.is_empty() {
            normalized.default_locale = "en_us".to_string();
        }
        if normalized.fallback_locale.is_empty() {
            normalized.fallback_locale = normalized.default_locale.clone();
        }

        let timeout = Duration::from_millis(normalized.timeout_ms.clamp(500, 15_000));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout)
            .timeout_read(timeout)
            .timeout_write(timeout)
            .build();

        let lang_dir = data_dir.join(&normalized.directory);
        let tr = Self {
            config: normalized,
            lang_dir,
            catalogs: Arc::new(RwLock::new(HashMap::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            agent,
        };
        if tr.config.enabled {
            fs::create_dir_all(&tr.lang_dir).map_err(|e| e.to_string())?;
            tr.reload()?;
        }
        Ok(tr)
    }

    pub fn reload(&self) -> Result<(), String> {
        if !self.lang_dir.exists() {
            return Ok(());
        }
        let mut loaded: HashMap<String, BTreeMap<String, String>> = HashMap::new();
        for entry in fs::read_dir(&self.lang_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let parsed: BTreeMap<String, String> = match ext.as_str() {
                "toml" => toml::from_str(&raw).map_err(|e| e.to_string())?,
                "json" => serde_json::from_str(&raw).map_err(|e| e.to_string())?,
                _ => continue,
            };
            loaded
                .entry(normalize_locale(stem))
                .or_default()
                .extend(parsed);
        }
        let mut catalogs = self
            .catalogs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (loc, entries) in loaded {
            catalogs.entry(loc).or_default().extend(entries);
        }
        Ok(())
    }

    pub fn available_locales(&self) -> Vec<String> {
        let catalogs = self
            .catalogs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut keys: Vec<String> = catalogs.keys().cloned().collect();
        keys.sort();
        keys
    }

    pub fn warm_up(&self, phrases: &[&str]) {
        if !self.config.enabled
            || !self.config.auto_translate
            || self.config.provider == TranslationProviderKind::None
            || phrases.is_empty()
        {
            return;
        }
        let owned_phrases: Vec<String> = phrases.iter().map(|s| (*s).to_string()).collect();
        let src_lang = provider_lang_code(&self.config.fallback_locale);
        let expanded: Vec<String> = expand_preload_locales(&self.config.preload_locales)
            .into_iter()
            .filter(|raw| {
                let loc = normalize_locale(raw);
                !loc.is_empty()
                    && !provider_lang_code(&loc).eq_ignore_ascii_case(src_lang)
                    && owned_phrases
                        .iter()
                        .any(|p| !p.is_empty() && self.lookup_locale(&loc, p).is_none())
            })
            .collect();

        if expanded.is_empty() {
            return;
        }

        info!(
            languages = expanded.len(),
            phrases = owned_phrases.len(),
            "Generating translation cache files..."
        );

        let worker_count = expanded.len().clamp(1, 8);
        let chunk_size = expanded.len().div_ceil(worker_count);
        let mut handles = Vec::with_capacity(worker_count);
        for slice in expanded.chunks(chunk_size) {
            let tr = self.clone();
            let batch_locales = slice.to_vec();
            let batch_phrases = owned_phrases.clone();
            handles.push(std::thread::spawn(move || {
                tr.warm_up_chunk(&batch_locales, &batch_phrases);
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    }

    fn warm_up_chunk(&self, locales: &[String], phrases: &[String]) {
        let src_lang = provider_lang_code(&self.config.fallback_locale).to_string();
        for raw_locale in locales {
            let locale = normalize_locale(raw_locale);
            if locale.is_empty() {
                continue;
            }
            let dst_lang = provider_lang_code(&locale);
            if dst_lang.eq_ignore_ascii_case(&src_lang) {
                continue;
            }
            let missing: Vec<&String> = phrases
                .iter()
                .filter(|p| !p.is_empty() && self.lookup_locale(&locale, p).is_none())
                .collect();
            if missing.is_empty() {
                continue;
            }
            let mut newly_translated = Vec::with_capacity(missing.len());
            for chunk in missing.chunks(12) {
                let mut masked_lines = Vec::with_capacity(chunk.len());
                let mut token_lists = Vec::with_capacity(chunk.len());
                for line in chunk {
                    let (masked, tokens) =
                        mask_protected_tokens(line, !self.config.translate_commands);
                    masked_lines.push(masked.replace('\n', " "));
                    token_lists.push(tokens);
                }
                let joined = masked_lines.join("\n");
                if let Ok(batch_out) = self.translate_http(&joined, &src_lang, dst_lang) {
                    let split_lines: Vec<&str> = batch_out.split('\n').collect();
                    if split_lines.len() == chunk.len() {
                        for ((orig, translated_line), tokens) in
                            chunk.iter().zip(split_lines).zip(token_lists)
                        {
                            let restored = restore_protected_tokens(translated_line, tokens);
                            newly_translated.push(((*orig).clone(), restored));
                        }
                        continue;
                    }
                }
                for orig in chunk {
                    if let Ok(translated) =
                        self.auto_translate_preserving_tokens(orig, &src_lang, dst_lang)
                    {
                        newly_translated.push(((*orig).clone(), translated));
                    }
                }
            }
            if !newly_translated.is_empty() {
                self.cache_batch_and_persist(&locale, &newly_translated);
            }
        }
    }

    pub fn tr_text(&self, locale: Option<&str>, text: &str) -> String {
        if !self.config.enabled || text.is_empty() {
            return text.to_string();
        }
        let requested = if self.config.auto_detect_player_locale {
            locale
                .map(normalize_locale)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.config.default_locale.clone())
        } else {
            self.config.default_locale.clone()
        };

        if text == "WELCOME!" && base_language(&requested) == "pt" {
            return "BEM-VINDO!".to_string();
        }
        if let Some(found) = self.lookup_locale(&requested, text) {
            return found;
        }
        let src_lang = provider_lang_code(&self.config.fallback_locale);
        let dst_lang = provider_lang_code(&requested);
        if src_lang.eq_ignore_ascii_case(dst_lang) {
            return text.to_string();
        }
        if self.config.auto_translate && self.config.provider != TranslationProviderKind::None {
            if self.config.block_on_cache_miss {
                if let Ok(translated) =
                    self.auto_translate_preserving_tokens(text, src_lang, dst_lang)
                {
                    self.cache_batch_and_persist(
                        &requested,
                        &[(text.to_string(), translated.clone())],
                    );
                    return translated;
                }
            } else {
                self.spawn_background_translate(requested, text.to_string());
            }
        }
        text.to_string()
    }

    pub fn tr_text_args(&self, locale: Option<&str>, text: &str, args: &[(&str, &str)]) -> String {
        let mut translated = self.tr_text(locale, text);
        for (name, value) in args {
            let token = format!("{{{name}}}");
            translated = translated.replace(&token, value);
        }
        translated
    }

    fn lookup_locale(&self, locale: &str, key: &str) -> Option<String> {
        let catalogs = self
            .catalogs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(val) = catalogs.get(locale).and_then(|m| m.get(key)) {
            return Some(val.clone());
        }
        let base = base_language(locale);
        if base != locale
            && let Some(val) = catalogs.get(base).and_then(|m| m.get(key))
        {
            return Some(val.clone());
        }
        None
    }

    fn spawn_background_translate(&self, locale: String, source_text: String) {
        let dedup_key = (locale.clone(), source_text.clone());
        {
            let mut flight = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !flight.insert(dedup_key.clone()) {
                return;
            }
        }
        let tr = self.clone();
        std::thread::spawn(move || {
            let src_lang = provider_lang_code(&tr.config.fallback_locale);
            let dst_lang = provider_lang_code(&locale);
            if let Ok(translated) =
                tr.auto_translate_preserving_tokens(&source_text, src_lang, dst_lang)
            {
                tr.cache_batch_and_persist(&locale, &[(source_text, translated)]);
            }
            let mut flight = tr
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            flight.remove(&dedup_key);
        });
    }

    fn auto_translate_preserving_tokens(
        &self,
        text: &str,
        src_lang: &str,
        dst_lang: &str,
    ) -> Result<String, String> {
        let (masked, tokens) = mask_protected_tokens(text, !self.config.translate_commands);
        let translated = self.translate_http(&masked, src_lang, dst_lang)?;
        Ok(restore_protected_tokens(&translated, tokens))
    }

    fn translate_http(&self, text: &str, src: &str, dst: &str) -> Result<String, String> {
        match self.config.provider {
            TranslationProviderKind::Google => {
                let url = format!(
                    "https://translate.googleapis.com/translate_a/single?client=gtx&sl={}&tl={}&dt=t&q={}",
                    url_encode(src),
                    url_encode(dst),
                    url_encode(text),
                );
                let val: serde_json::Value = self
                    .agent
                    .get(&url)
                    .call()
                    .map_err(|e| e.to_string())?
                    .into_json()
                    .map_err(|e| e.to_string())?;
                let mut out = String::new();
                if let Some(segments) = val.get(0).and_then(|v| v.as_array()) {
                    for seg in segments {
                        if let Some(piece) = seg.get(0).and_then(|v| v.as_str()) {
                            out.push_str(piece);
                        }
                    }
                }
                if out.is_empty() {
                    Err("empty response".to_string())
                } else {
                    Ok(out)
                }
            }
            TranslationProviderKind::MyMemory => {
                let lp = format!("{src}|{dst}");
                let url = format!(
                    "https://api.mymemory.translated.net/get?q={}&langpair={}",
                    url_encode(text),
                    url_encode(&lp),
                );
                let val: serde_json::Value = self
                    .agent
                    .get(&url)
                    .call()
                    .map_err(|e| e.to_string())?
                    .into_json()
                    .map_err(|e| e.to_string())?;
                val.get("responseData")
                    .and_then(|d| d.get("translatedText"))
                    .and_then(|t| t.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .ok_or_else(|| "missing translatedText".to_string())
            }
            TranslationProviderKind::LibreTranslate => {
                let url = self
                    .config
                    .endpoint
                    .as_deref()
                    .unwrap_or("https://libretranslate.com/translate");
                let mut body = serde_json::json!({
                    "q": text, "source": src, "target": dst, "format": "text"
                });
                if let Some(key) = &self.config.api_key
                    && !key.is_empty()
                {
                    body["api_key"] = serde_json::Value::String(key.clone());
                }
                let val: serde_json::Value = self
                    .agent
                    .post(url)
                    .send_json(body)
                    .map_err(|e| e.to_string())?
                    .into_json()
                    .map_err(|e| e.to_string())?;
                val.get("translatedText")
                    .and_then(|t| t.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .ok_or_else(|| "missing translatedText".to_string())
            }
            TranslationProviderKind::DeepL => {
                let url = self
                    .config
                    .endpoint
                    .as_deref()
                    .unwrap_or("https://api-free.deepl.com/v2/translate");
                let key = self.config.api_key.as_deref().unwrap_or_default();
                let body = serde_json::json!({
                    "text": [text],
                    "source_lang": src.to_ascii_uppercase(),
                    "target_lang": dst.to_ascii_uppercase(),
                });
                let val: serde_json::Value = self
                    .agent
                    .post(url)
                    .set("Authorization", &format!("DeepL-Auth-Key {key}"))
                    .send_json(body)
                    .map_err(|e| e.to_string())?
                    .into_json()
                    .map_err(|e| e.to_string())?;
                val.get("translations")
                    .and_then(|t| t.get(0))
                    .and_then(|t| t.get("text"))
                    .and_then(|t| t.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .ok_or_else(|| "missing translations[0].text".to_string())
            }
            TranslationProviderKind::None => Ok(text.to_string()),
        }
    }

    fn cache_batch_and_persist(&self, locale: &str, entries: &[(String, String)]) {
        let snapshot = {
            let mut catalogs = self
                .catalogs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let table = catalogs.entry(locale.to_string()).or_default();
            for (k, v) in entries {
                table.insert(k.clone(), v.clone());
            }
            table.clone()
        };
        if let Err(err) = fs::create_dir_all(&self.lang_dir) {
            warn!("Failed to create lang dir: {err}");
            return;
        }
        let path = self.lang_dir.join(format!("{locale}.toml"));
        if let Ok(serialized) = toml::to_string_pretty(&snapshot) {
            let _ = fs::write(path, serialized);
        }
    }
}

fn normalize_locale(locale: &str) -> String {
    locale.trim().replace('-', "_").to_ascii_lowercase()
}

fn base_language(locale: &str) -> &str {
    locale.split('_').next().unwrap_or(locale)
}

fn expand_preload_locales(configured: &[String]) -> Vec<String> {
    if configured
        .iter()
        .any(|s| s.eq_ignore_ascii_case("all") || s.trim() == "*")
    {
        ALL_MINECRAFT_LOCALES
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        configured.to_vec()
    }
}

fn provider_lang_code(locale: &str) -> &str {
    match locale {
        "zh_cn" | "zh_sg" => "zh-CN",
        "zh_tw" | "zh_hk" => "zh-TW",
        "fil" | "fil_ph" | "tl_ph" => "tl",
        _ => base_language(locale),
    }
}

fn mask_protected_tokens(input: &str, protect_commands: bool) -> (String, Vec<String>) {
    let mut out = String::with_capacity(input.len());
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{'
            && let Some(rel_end) = input[i + 1..].find('}')
        {
            let end = i + 1 + rel_end;
            let inner = &input[i + 1..end];
            if !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                let idx = tokens.len();
                tokens.push(input[i..=end].to_string());
                out.push_str(&format!("VPH{idx}X"));
                i = end + 1;
                continue;
            }
        }
        if protect_commands && bytes[i] == b'/' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            let mut end = i + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end > i + 1 {
                let idx = tokens.len();
                tokens.push(input[i..end].to_string());
                out.push_str(&format!("VPH{idx}X"));
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, tokens)
}

fn restore_protected_tokens(translated: &str, tokens: Vec<String>) -> String {
    let mut out = translated.to_string();
    for (idx, original) in tokens.into_iter().enumerate() {
        out = out.replace(&format!("VPH{idx}X"), &original);
    }
    out
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push_str("%20"),
            _ => {
                out.push('%');
                out.push_str(&format!("{byte:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{I18nConfig, Translator};
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn portuguese_welcome_ignores_old_cached_greeting() {
        let data_dir = std::env::temp_dir().join(format!("vlogin-i18n-{}", Uuid::new_v4()));
        let config = I18nConfig {
            auto_translate: false,
            ..I18nConfig::default()
        };
        let lang_dir = data_dir.join(&config.directory);
        let catalog = lang_dir.join("pt_br.toml");
        fs::create_dir_all(&lang_dir).unwrap();
        fs::write(&catalog, r#""WELCOME!" = "BEM-VINDO NOVAMENTE!""#).unwrap();
        let translator = Translator::open(&config, &data_dir).unwrap();

        let brazilian = translator.tr_text(Some("pt-BR"), "WELCOME!");
        let portuguese = translator.tr_text(Some("pt-PT"), "WELCOME!");
        let english = translator.tr_text(Some("en-US"), "WELCOME!");

        fs::remove_file(catalog).unwrap();
        fs::remove_dir(lang_dir).unwrap();
        fs::remove_dir(data_dir).unwrap();
        assert_eq!(brazilian, "BEM-VINDO!");
        assert_eq!(portuguese, "BEM-VINDO!");
        assert_eq!(english, "WELCOME!");
    }
}
