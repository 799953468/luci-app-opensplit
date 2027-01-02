use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::env::AppEnv;
use crate::error::{OpenSplitError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UciValue {
    Option(String),
    List(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UciSection {
    pub stype: String,
    pub name: Option<String>,
    pub canonical_id: String,
    pub anonymous: bool,
    pub options: HashMap<String, UciValue>,
    pub option_order: Vec<String>,
}

impl UciSection {
    fn set_option(&mut self, key: String, val: String) {
        if !self.options.contains_key(&key) {
            self.option_order.push(key.clone());
        }
        self.options.insert(key, UciValue::Option(val));
    }

    fn add_list(&mut self, key: String, val: String) {
        match self.options.get_mut(&key) {
            Some(UciValue::List(items)) => {
                items.push(val);
            }
            Some(UciValue::Option(prev)) => {
                let promoted = vec![prev.clone(), val];
                self.options.insert(key, UciValue::List(promoted));
            }
            None => {
                self.option_order.push(key.clone());
                self.options.insert(key, UciValue::List(vec![val]));
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UciPackage {
    pub package_name: Option<String>,
    pub sections: Vec<UciSection>,
    named_index: HashMap<String, usize>,
    type_indices: HashMap<String, Vec<usize>>,
}

impl UciPackage {
    pub fn load(env: &AppEnv, pkg: &str) -> Result<Self> {
        let path = env.uci_path(pkg);
        Self::load_from_path(&path)
    }

    pub fn load_or_empty(env: &AppEnv, pkg: &str) -> Result<Self> {
        let path = env.uci_path(pkg);
        match fs::read_to_string(&path) {
            Ok(content) => Self::parse(&content),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(OpenSplitError::Io(err)),
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Result<Self> {
        let mut pkg = Self::default();
        let mut current_idx: Option<usize> = None;

        let mut cursor = TokenCursor::new(content);
        while let Some(tokens) = cursor.next_statement()? {
            if tokens.is_empty() {
                continue;
            }
            let kw = tokens[0].as_str();
            match kw {
                "package" => {
                    if tokens.len() < 2 {
                        return Err(OpenSplitError::Uci(format!(
                            "line {}: missing package name",
                            cursor.last_stmt_line
                        )));
                    }
                    pkg.package_name = Some(tokens[1].clone());
                }
                "config" => {
                    if tokens.len() < 2 {
                        return Err(OpenSplitError::Uci(format!(
                            "line {}: missing section type after 'config'",
                            cursor.last_stmt_line
                        )));
                    }
                    let stype = tokens[1].clone();
                    let raw_name = tokens.get(2).cloned().filter(|s| !s.is_empty());
                    let type_list = pkg.type_indices.entry(stype.clone()).or_default();
                    let anon_ordinal = type_list.len();
                    let (canonical_id, anonymous, name) = match raw_name {
                        Some(n) => (n.clone(), false, Some(n)),
                        None => (format!("@{stype}[{anon_ordinal}]"), true, None),
                    };
                    let idx = pkg.sections.len();
                    if let Some(ref n) = name {
                        pkg.named_index.insert(n.clone(), idx);
                    }
                    type_list.push(idx);
                    pkg.sections.push(UciSection {
                        stype,
                        name,
                        canonical_id,
                        anonymous,
                        options: HashMap::new(),
                        option_order: Vec::new(),
                    });
                    current_idx = Some(idx);
                }
                "option" => {
                    let Some(idx) = current_idx else {
                        return Err(OpenSplitError::Uci(format!(
                            "line {}: 'option' outside any 'config' section",
                            cursor.last_stmt_line
                        )));
                    };
                    if tokens.len() < 2 {
                        return Err(OpenSplitError::Uci(format!(
                            "line {}: missing option name",
                            cursor.last_stmt_line
                        )));
                    }
                    let key = tokens[1].clone();
                    let val = tokens.get(2).cloned().unwrap_or_default();
                    pkg.sections[idx].set_option(key, val);
                }
                "list" => {
                    let Some(idx) = current_idx else {
                        return Err(OpenSplitError::Uci(format!(
                            "line {}: 'list' outside any 'config' section",
                            cursor.last_stmt_line
                        )));
                    };
                    if tokens.len() < 2 {
                        return Err(OpenSplitError::Uci(format!(
                            "line {}: missing list option name",
                            cursor.last_stmt_line
                        )));
                    }
                    let key = tokens[1].clone();
                    let val = tokens.get(2).cloned().unwrap_or_default();
                    pkg.sections[idx].add_list(key, val);
                }
                other => {
                    return Err(OpenSplitError::Uci(format!(
                        "line {}: unknown UCI keyword '{other}'",
                        cursor.last_stmt_line
                    )));
                }
            }
        }

        Ok(pkg)
    }

    pub fn resolve_section(&self, sec: &str) -> Option<&UciSection> {
        if let Some((stype, idx_str)) = parse_anonymous_selector(sec) {
            let list = self.type_indices.get(stype)?;
            let idx_val: isize = idx_str.parse().ok()?;
            let resolved = if idx_val < 0 {
                let abs = idx_val.checked_neg()? as usize;
                if abs == 0 || abs > list.len() {
                    return None;
                }
                list[list.len() - abs]
            } else {
                *list.get(idx_val as usize)?
            };
            return self.sections.get(resolved);
        }

        if let Some(&idx) = self.named_index.get(sec) {
            return self.sections.get(idx);
        }

        None
    }

    pub fn section_type(&self, sec: &str) -> Option<&str> {
        self.resolve_section(sec).map(|s| s.stype.as_str())
    }

    pub fn get_option(&self, sec: &str, opt: &str) -> Option<String> {
        let section = self.resolve_section(sec)?;
        match section.options.get(opt)? {
            UciValue::Option(val) => Some(val.clone()),
            UciValue::List(items) => Some(items.join(" ")),
        }
    }

    pub fn get_option_or(&self, sec: &str, opt: &str, default: &str) -> String {
        match self.get_option(sec, opt) {
            Some(v) if !v.is_empty() => v,
            _ => default.to_string(),
        }
    }

    pub fn get_bool(&self, sec: &str, opt: &str, default: bool) -> bool {
        match self.get_option(sec, opt) {
            Some(val) if !val.is_empty() => parse_uci_bool(&val),
            _ => default,
        }
    }

    pub fn get_list(&self, sec: &str, opt: &str) -> Vec<String> {
        let Some(section) = self.resolve_section(sec) else {
            return Vec::new();
        };
        match section.options.get(opt) {
            Some(UciValue::List(items)) => items.clone(),
            Some(UciValue::Option(val)) => {
                if val.is_empty() {
                    Vec::new()
                } else {
                    vec![val.clone()]
                }
            }
            None => Vec::new(),
        }
    }

    pub fn list_sections(&self, stype: &str) -> Vec<String> {
        let Some(indices) = self.type_indices.get(stype) else {
            return Vec::new();
        };
        indices
            .iter()
            .filter_map(|&idx| self.sections.get(idx).map(|s| s.canonical_id.clone()))
            .collect()
    }

    pub fn count_sections(&self, stype: &str) -> usize {
        self.type_indices.get(stype).map_or(0, Vec::len)
    }
}

pub fn parse_uci_bool(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_anonymous_selector(sec: &str) -> Option<(&str, &str)> {
    let rest = sec.strip_prefix('@')?;
    let open = rest.find('[')?;
    let close = rest.rfind(']')?;
    if close + 1 != rest.len() || close <= open + 1 {
        return None;
    }
    let stype = &rest[..open];
    let idx = &rest[open + 1..close];
    if stype.is_empty() {
        return None;
    }
    Some((stype, idx))
}

struct TokenCursor<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    line: usize,
    last_stmt_line: usize,
}

impl<'a> TokenCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            src,
            pos: 0,
            line: 1,
            last_stmt_line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance(&mut self, count: usize) {
        for &b in &self.bytes[self.pos..self.pos + count] {
            if b == b'\n' {
                self.line += 1;
            }
        }
        self.pos += count;
    }

    fn skip_horizontal_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t') {
                self.advance(1);
            } else {
                break;
            }
        }
    }

    fn skip_to_eol(&mut self) {
        while let Some(b) = self.peek() {
            if b == b'\n' {
                self.advance(1);
                break;
            }
            self.advance(1);
        }
    }

    fn next_statement(&mut self) -> Result<Option<Vec<String>>> {
        loop {
            while let Some(b) = self.peek() {
                match b {
                    b' ' | b'\t' | b'\r' | b'\n' => {
                        self.advance(1);
                    }
                    b'#' => {
                        self.skip_to_eol();
                    }
                    b';' => {
                        self.advance(1);
                    }
                    _ => break,
                }
            }

            if self.pos >= self.bytes.len() {
                return Ok(None);
            }

            self.last_stmt_line = self.line;
            let mut tokens = Vec::new();

            loop {
                self.skip_horizontal_ws();
                match self.peek() {
                    None => break,
                    Some(b'\r') => {
                        self.advance(1);
                        if self.peek() == Some(b'\n') {
                            self.advance(1);
                        }
                        break;
                    }
                    Some(b'\n') => {
                        self.advance(1);
                        break;
                    }
                    Some(b';') => {
                        self.advance(1);
                        break;
                    }
                    Some(b'#') => {
                        self.skip_to_eol();
                        break;
                    }
                    Some(b'\\') if self.is_line_continuation() => {
                        self.consume_line_continuation();
                        continue;
                    }
                    Some(_) => {
                        let tok = self.read_token()?;
                        tokens.push(tok);
                    }
                }
            }

            if !tokens.is_empty() {
                return Ok(Some(tokens));
            }
        }
    }

    fn is_line_continuation(&self) -> bool {
        if self.peek() != Some(b'\\') {
            return false;
        }
        matches!(
            self.bytes.get(self.pos + 1).copied(),
            Some(b'\n') | Some(b'\r')
        )
    }

    fn consume_line_continuation(&mut self) {
        self.advance(1); // '\'
        if self.peek() == Some(b'\r') {
            self.advance(1);
        }
        if self.peek() == Some(b'\n') {
            self.advance(1);
        }
    }

    fn read_token(&mut self) -> Result<String> {
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'#' => break,
                b'\'' => {
                    self.read_single_quoted(&mut out)?;
                }
                b'"' => {
                    self.read_double_quoted(&mut out)?;
                }
                b'\\' if self.is_line_continuation() => {
                    break;
                }
                b'\\' => {
                    self.advance(1);
                    if self.pos < self.bytes.len() {
                        let ch = self.next_char();
                        out.push(ch);
                    }
                }
                _ => {
                    let ch = self.next_char();
                    out.push(ch);
                }
            }
        }
        Ok(out)
    }

    fn next_char(&mut self) -> char {
        let rest = &self.src[self.pos..];
        let ch = rest.chars().next().unwrap_or('\0');
        self.advance(ch.len_utf8());
        ch
    }

    fn read_single_quoted(&mut self, out: &mut String) -> Result<()> {
        let start_line = self.line;
        self.advance(1); // opening '\''
        loop {
            if self.pos >= self.bytes.len() {
                return Err(OpenSplitError::Uci(format!(
                    "line {start_line}: unterminated single-quoted string"
                )));
            }
            if self.peek() == Some(b'\'') {
                self.advance(1);
                // Handle standard shell/UCI '\'' idiom when concatenated without whitespace
                // Note: outer read_token loop naturally handles adjacent `'a'\''b'` because
                // `\'` inside unquoted mode or Wait: in unquoted mode `\` followed by `'`!
                // Wait: `'foo'\''bar'`: after closing `'`, next bytes are `\'` followed by `'bar'`.
                // Let's check for `\''` or handle `\\` / `\'` right here if needed:
                // Actually in POSIX sh/UCI `'foo'\''bar'` is:
                //   single-quoted `foo`, then unquoted `\'` (escaped `'`), then single-quoted `bar`!
                // Let's handle unquoted `\` escaping in `read_token` too!
                return Ok(());
            }
            let ch = self.next_char();
            if ch == '\r' && self.peek() == Some(b'\n') {
                // Normalize CRLF inside multiline strings to LF
                out.push('\n');
                self.advance(1);
            } else {
                out.push(ch);
            }
        }
    }

    fn read_double_quoted(&mut self, out: &mut String) -> Result<()> {
        let start_line = self.line;
        self.advance(1); // opening '"'
        loop {
            if self.pos >= self.bytes.len() {
                return Err(OpenSplitError::Uci(format!(
                    "line {start_line}: unterminated double-quoted string"
                )));
            }
            match self.peek() {
                Some(b'"') => {
                    self.advance(1);
                    return Ok(());
                }
                Some(b'\\') => {
                    self.advance(1);
                    match self.peek() {
                        None => {
                            return Err(OpenSplitError::Uci(format!(
                                "line {start_line}: unterminated escape in double-quoted string"
                            )));
                        }
                        Some(b'\\') => {
                            out.push('\\');
                            self.advance(1);
                        }
                        Some(b'"') => {
                            out.push('"');
                            self.advance(1);
                        }
                        Some(b'n') => {
                            out.push('\n');
                            self.advance(1);
                        }
                        Some(b't') => {
                            out.push('\t');
                            self.advance(1);
                        }
                        Some(b'r') => {
                            out.push('\r');
                            self.advance(1);
                        }
                        Some(b'\r') => {
                            self.advance(1);
                            if self.peek() == Some(b'\n') {
                                self.advance(1);
                            }
                        }
                        Some(b'\n') => {
                            self.advance(1);
                        }
                        Some(_) => {
                            let ch = self.next_char();
                            out.push('\\');
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    let ch = self.next_char();
                    if ch == '\r' && self.peek() == Some(b'\n') {
                        out.push('\n');
                        self.advance(1);
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("uci")
            .join(name)
    }

    #[test]
    fn parses_package_comments_quotes_escapes_and_multiline() {
        // Notice `'it'\''s'` in unquoted+single-quoted needs `\` escape in read_token!
        // Let's verify our implementation handles `'it'\''s'`!
        let input = "\
package 'opensplit'\r
# full line comment\r
config global 'main' # inline comment\r
\toption enabled '1'\r
\toption title 'it'\\''s a \"test\"'\r
\toption dq \"line1\\nline2\\t\\\\\\\"end\\\"\"\r
\toption multi 'hello\r
world'\r
\toption bare unquoted_val # trailing comment\r
\tlist lan_ifaces 'br-lan'\r
\tlist lan_ifaces \"eth0\"\r
\toption overwrite 'first'\r
\toption overwrite 'second'\r
\r
config rule\r
\toption name 'anon_first'\r
\r
config rule\r
\toption name 'anon_last'\r
";
        let pkg = UciPackage::parse(input).expect("parse uci");
        assert_eq!(pkg.package_name.as_deref(), Some("opensplit"));
        assert_eq!(pkg.section_type("main"), Some("global"));
        assert_eq!(pkg.get_bool("main", "enabled", false), true);
        assert_eq!(
            pkg.get_option("main", "title").as_deref(),
            Some("it's a \"test\"")
        );
        assert_eq!(
            pkg.get_option("main", "dq").as_deref(),
            Some("line1\nline2\t\\\"end\"")
        );
        assert_eq!(
            pkg.get_option("main", "multi").as_deref(),
            Some("hello\nworld")
        );
        assert_eq!(
            pkg.get_option("main", "bare").as_deref(),
            Some("unquoted_val")
        );
        assert_eq!(
            pkg.get_list("main", "lan_ifaces"),
            vec!["br-lan".to_string(), "eth0".to_string()]
        );
        assert_eq!(
            pkg.get_option("main", "lan_ifaces").as_deref(),
            Some("br-lan eth0")
        );
        assert_eq!(pkg.get_option("main", "overwrite").as_deref(), Some("second"));

        assert_eq!(pkg.count_sections("rule"), 2);
        assert_eq!(
            pkg.list_sections("rule"),
            vec!["@rule[0]".to_string(), "@rule[1]".to_string()]
        );
        assert_eq!(
            pkg.get_option("@rule[0]", "name").as_deref(),
            Some("anon_first")
        );
        assert_eq!(
            pkg.get_option("@rule[-1]", "name").as_deref(),
            Some("anon_last")
        );
        assert_eq!(
            pkg.get_option("@rule[-2]", "name").as_deref(),
            Some("anon_first")
        );
        assert_eq!(pkg.get_option("@rule[-3]", "name"), None);
        assert_eq!(pkg.section_type("@rule[1]"), Some("rule"));
    }

    #[test]
    fn bool_variants_and_list_promotion() {
        let input = "
config test 's'
\toption b1 '1'
\toption b2 'TRUE'
\toption b3 'Yes'
\toption b4 'on'
\toption b5 '0'
\toption b6 'false'
\toption b7 'no'
\toption items 'one'
\tlist items 'two'
\tlist reset_me 'a'
\toption reset_me 'single'
";
        let pkg = UciPackage::parse(input).unwrap();
        assert!(pkg.get_bool("s", "b1", false));
        assert!(pkg.get_bool("s", "b2", false));
        assert!(pkg.get_bool("s", "b3", false));
        assert!(pkg.get_bool("s", "b4", false));
        assert!(!pkg.get_bool("s", "b5", true));
        assert!(!pkg.get_bool("s", "b6", true));
        assert!(!pkg.get_bool("s", "b7", true));
        assert!(pkg.get_bool("s", "missing", true));
        assert!(!pkg.get_bool("s", "missing", false));
        assert_eq!(
            pkg.get_list("s", "items"),
            vec!["one".to_string(), "two".to_string()]
        );
        assert_eq!(pkg.get_list("s", "reset_me"), vec!["single".to_string()]);
    }

    #[test]
    fn loads_all_repository_uci_fixtures() {
        let env = AppEnv::from_lookup(|k| {
            if k == "OPENSPLIT_UCI_CONF_DIR" {
                Some(
                    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("tests")
                        .join("fixtures")
                        .join("uci")
                        .to_string_lossy()
                        .into_owned(),
                )
            } else {
                None
            }
        });

        let dhcp = UciPackage::load(&env, "dhcp_default").unwrap();
        assert_eq!(dhcp.count_sections("dnsmasq"), 1);
        assert_eq!(
            dhcp.get_option("@dnsmasq[0]", "confdir").as_deref(),
            Some("/tmp/dnsmasq.d")
        );
        assert!(dhcp.get_bool("@dnsmasq[0]", "domainneeded", false));

        let fw_ok = UciPackage::load_from_path(&fixture_path("firewall_ppe_ok")).unwrap();
        assert!(fw_ok.get_bool("@defaults[0]", "flow_offloading", false));
        assert!(fw_ok.get_bool("@defaults[0]", "flow_offloading_hw", false));

        let dedicated = UciPackage::load(&env, "opensplit_dedicated").unwrap();
        assert_eq!(
            dedicated.list_sections("gateway"),
            vec!["gw_main".to_string(), "gw_backup".to_string()]
        );
        assert_eq!(
            dedicated.list_sections("rule"),
            vec![
                "cn_direct".to_string(),
                "overseas_proxy".to_string(),
                "direct_ports".to_string()
            ]
        );
        assert_eq!(
            dedicated.get_list("overseas_proxy", "domain"),
            vec!["openai.com".to_string(), "claude.ai".to_string()]
        );

        let single_arm = UciPackage::load(&env, "opensplit_single_arm").unwrap();
        assert_eq!(
            single_arm.get_option("gw_sa", "topology").as_deref(),
            Some("auto")
        );

        let default_cfg = UciPackage::load_from_path(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("opensplit")
                .join("files")
                .join("etc")
                .join("config")
                .join("opensplit"),
        )
        .unwrap();
        assert!(!default_cfg.get_bool("main", "enabled", true));
        assert_eq!(default_cfg.count_sections("gateway"), 2);
        assert_eq!(default_cfg.count_sections("rule"), 3);
        assert_eq!(default_cfg.count_sections("bypass_device"), 2);

        let err = UciPackage::load(&env, "nonexistent_pkg").unwrap_err();
        assert!(matches!(err, OpenSplitError::Io(_)));
    }
}
