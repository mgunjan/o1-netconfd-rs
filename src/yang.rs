//! Generic YANG 1.1 schema registry, AST validator, XPath 1.0 / subtree filtering,
//! RFC 8525 `ietf-yang-library`, and RFC 6022 `<get-schema>` (`#4`).

use crate::datastore::{xml_escape, NetconfError};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const YANG_LIB_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
pub const NETCONF_MON_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
pub const DATASTORES_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-datastores";
pub const ORIGIN_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-origin";
pub const NMDA_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-nmda";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YangLeafType {
    String,
    Boolean,
    Uint32,
    Uint64,
    Enumeration(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct YangSchemaNode {
    pub name: String,
    pub kind: YangNodeKind,
    pub config: bool,
    pub key: Option<String>,
    pub leaf_type: Option<YangLeafType>,
    pub children: BTreeMap<String, YangSchemaNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YangNodeKind {
    Container,
    List,
    Leaf,
}

#[derive(Debug, Clone)]
pub struct YangModuleMeta {
    pub name: String,
    pub revision: String,
    pub namespace: String,
    pub prefix: String,
    pub yang_version: String,
    pub raw_yang: String,
    pub root_nodes: BTreeMap<String, YangSchemaNode>,
}

#[derive(Debug, Clone)]
pub struct YangRegistry {
    modules: Vec<YangModuleMeta>,
    by_ns: BTreeMap<String, usize>,
    by_name: BTreeMap<String, usize>,
    content_id: String,
    strict_mode: bool,
}

const EMBEDDED_MODULES: &[(&str, &str)] = &[
    (
        "demo-nrcelldu@2026-11-25.yang",
        include_str!("../yang/demo-nrcelldu@2026-11-25.yang"),
    ),
    (
        "mgunjan-nrcelldu@2026-11-28.yang",
        include_str!("../yang/mgunjan-nrcelldu@2026-11-28.yang"),
    ),
    (
        "mgunjan-nrcellcu@2026-11-27.yang",
        include_str!("../yang/mgunjan-nrcellcu@2026-11-27.yang"),
    ),
    (
        "mgunjan-6g-ntn@2026-11-29.yang",
        include_str!("../yang/mgunjan-6g-ntn@2026-11-29.yang"),
    ),
    (
        "mgunjan-6g-isac@2026-11-29.yang",
        include_str!("../yang/mgunjan-6g-isac@2026-11-29.yang"),
    ),
    (
        "mgunjan-sync-example@2026-11-27.yang",
        include_str!("../yang/mgunjan-sync-example@2026-11-27.yang"),
    ),
    (
        "mgunjan-provenance@2026-11-27.yang",
        include_str!("../yang/mgunjan-provenance@2026-11-27.yang"),
    ),
    (
        "ietf-yang-library@2019-01-04.yang",
        include_str!("../yang/ietf-yang-library@2019-01-04.yang"),
    ),
    (
        "ietf-netconf-monitoring@2010-10-04.yang",
        include_str!("../yang/ietf-netconf-monitoring@2010-10-04.yang"),
    ),
    (
        "ietf-subscribed-notifications@2019-09-09.yang",
        include_str!("../yang/ietf-subscribed-notifications@2019-09-09.yang"),
    ),
    (
        "ietf-yang-push@2019-09-09.yang",
        include_str!("../yang/ietf-yang-push@2019-09-09.yang"),
    ),
    (
        "ietf-netconf-acm@2018-02-14.yang",
        include_str!("../yang/ietf-netconf-acm@2018-02-14.yang"),
    ),
    (
        "ietf-netconf-nmda@2019-01-07.yang",
        include_str!("../yang/ietf-netconf-nmda@2019-01-07.yang"),
    ),
];

impl Default for YangRegistry {
    fn default() -> Self {
        Self::default_embedded()
    }
}

impl YangRegistry {
    pub fn default_embedded() -> Self {
        let mut reg = Self {
            modules: Vec::new(),
            by_ns: BTreeMap::new(),
            by_name: BTreeMap::new(),
            content_id: String::new(),
            strict_mode: cfg!(feature = "yang-rs"),
        };
        for (_fname, src) in EMBEDDED_MODULES {
            if let Ok(m) = parse_yang_module(src) {
                reg.register_module(m);
            }
        }
        reg.recompute_content_id();
        reg
    }

    pub fn set_strict_mode(&mut self, strict: bool) {
        self.strict_mode = strict;
    }

    pub fn is_strict_mode(&self) -> bool {
        self.strict_mode
    }

    pub fn modules(&self) -> &[YangModuleMeta] {
        &self.modules
    }

    pub fn content_id(&self) -> &str {
        &self.content_id
    }

    pub fn load_dir(&mut self, dir: &Path) -> anyhow::Result<usize> {
        let mut loaded = 0usize;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("yang") {
                let raw = fs::read_to_string(&path)?;
                let module = parse_yang_module(&raw)?;
                self.register_module(module);
                loaded += 1;
            }
        }
        self.recompute_content_id();
        Ok(loaded)
    }

    pub fn register_yang_str(&mut self, raw: &str) -> anyhow::Result<()> {
        let m = parse_yang_module(raw)?;
        self.register_module(m);
        self.recompute_content_id();
        Ok(())
    }

    fn register_module(&mut self, m: YangModuleMeta) {
        if let Some(&idx) = self.by_name.get(&m.name) {
            self.by_ns.insert(m.namespace.clone(), idx);
            self.modules[idx] = m;
        } else {
            let idx = self.modules.len();
            self.by_ns.insert(m.namespace.clone(), idx);
            self.by_name.insert(m.name.clone(), idx);
            self.modules.push(m);
        }
    }

    fn recompute_content_id(&mut self) {
        let mut hasher = Sha256::new();
        for m in &self.modules {
            hasher.update(m.name.as_bytes());
            hasher.update(b"@");
            hasher.update(m.revision.as_bytes());
            hasher.update(b"|");
            hasher.update(m.raw_yang.as_bytes());
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(16);
        for &b in &digest[..8] {
            hex.push_str(&format!("{b:02x}"));
        }
        self.content_id = format!("o1-ylib-{hex}");
    }

    /// Render RFC 8525 `<yang-library>` and `<modules-state>` operational XML.
    pub fn render_yang_library_xml(&self) -> String {
        let mut mod_entries = String::new();
        let mut legacy_entries = String::new();
        for m in &self.modules {
            mod_entries.push_str(&format!(
                "<module>\
                   <name>{}</name>\
                   <revision>{}</revision>\
                   <namespace>{}</namespace>\
                 </module>",
                xml_escape(&m.name),
                xml_escape(&m.revision),
                xml_escape(&m.namespace),
            ));
            legacy_entries.push_str(&format!(
                "<module>\
                   <name>{}</name>\
                   <revision>{}</revision>\
                   <namespace>{}</namespace>\
                   <conformance-type>implement</conformance-type>\
                 </module>",
                xml_escape(&m.name),
                xml_escape(&m.revision),
                xml_escape(&m.namespace),
            ));
        }
        format!(
            "<yang-library xmlns=\"{YANG_LIB_NS}\" xmlns:ds=\"{DATASTORES_NS}\">\
               <module-set>\
                 <name>o1-complete</name>\
                 {mod_entries}\
               </module-set>\
               <schema>\
                 <name>o1-schema</name>\
                 <module-set>o1-complete</module-set>\
               </schema>\
               <datastore><name>ds:running</name><schema>o1-schema</schema></datastore>\
               <datastore><name>ds:candidate</name><schema>o1-schema</schema></datastore>\
               <datastore><name>ds:operational</name><schema>o1-schema</schema></datastore>\
               <content-id>{}</content-id>\
             </yang-library>\
             <modules-state xmlns=\"{YANG_LIB_NS}\">\
               <module-set-id>{}</module-set-id>\
               {legacy_entries}\
             </modules-state>",
            xml_escape(&self.content_id),
            xml_escape(&self.content_id),
        )
    }

    /// Render RFC 6022 `<netconf-state><schemas>...</schemas></netconf-state>`.
    pub fn render_netconf_monitoring_xml(&self) -> String {
        let mut schemas = String::new();
        for m in &self.modules {
            schemas.push_str(&format!(
                "<schema>\
                   <identifier>{}</identifier>\
                   <version>{}</version>\
                   <format>yang</format>\
                   <namespace>{}</namespace>\
                   <location>NETCONF</location>\
                 </schema>",
                xml_escape(&m.name),
                xml_escape(&m.revision),
                xml_escape(&m.namespace),
            ));
        }
        format!(
            "<netconf-state xmlns=\"{NETCONF_MON_NS}\"><schemas>{schemas}</schemas></netconf-state>"
        )
    }

    /// Serve RFC 6022 `<get-schema>` returning the YANG 1.1 module source.
    pub fn get_schema(
        &self,
        identifier: &str,
        version: Option<&str>,
        format: Option<&str>,
    ) -> Result<String, NetconfError> {
        if let Some(fmt) = format {
            let f = fmt.rsplit(':').next().unwrap_or(fmt);
            if !f.is_empty() && f != "yang" {
                return Err(NetconfError::invalid_value(format!(
                    "Unsupported schema format '{fmt}' (only 'yang' is supported)"
                )));
            }
        }
        let Some(&idx) = self.by_name.get(identifier) else {
            return Err(NetconfError::operation_failed(format!(
                "Requested YANG schema '{identifier}' not found"
            )));
        };
        let m = &self.modules[idx];
        if let Some(ver) = version {
            if !ver.is_empty() && ver != m.revision {
                return Err(NetconfError::operation_failed(format!(
                    "Requested YANG schema '{identifier}' revision '{ver}' does not match loaded revision '{}'",
                    m.revision
                )));
            }
        }
        Ok(format!(
            "<data xmlns=\"{NETCONF_MON_NS}\">{}</data>",
            xml_escape(&m.raw_yang)
        ))
    }

    /// Validate an XML datastore or `<config>` payload against the loaded YANG 1.1 AST.
    pub fn validate_xml_payload(
        &self,
        xml: &str,
        allow_state_nodes: bool,
    ) -> Result<(), NetconfError> {
        let tree = parse_xml_forest(xml)?;
        if tree.is_empty() {
            return Err(NetconfError::invalid_value(
                "Empty configuration payload in validation",
            ));
        }
        for elem in &tree {
            let ns = elem.namespace.as_deref().unwrap_or("");
            let mod_opt = if !ns.is_empty() {
                self.by_ns.get(ns).map(|&i| &self.modules[i])
            } else {
                self.modules
                    .iter()
                    .find(|m| m.root_nodes.contains_key(&elem.name))
            };
            let Some(module) = mod_opt else {
                return Err(NetconfError::invalid_value(format!(
                    "Unknown YANG namespace '{}' or top-level element '<{}>'",
                    ns, elem.name
                )));
            };
            if module.yang_version != "1.1" && self.strict_mode {
                return Err(NetconfError::invalid_value(format!(
                    "Module '{}' is not YANG 1.1",
                    module.name
                )));
            }
            let Some(schema_node) = module.root_nodes.get(&elem.name) else {
                return Err(NetconfError::invalid_value(format!(
                    "Element '<{}>' is not defined at root of YANG module '{}'",
                    elem.name, module.name
                )));
            };
            validate_elem_against_schema(elem, schema_node, &module.name, allow_state_nodes)?;
        }
        Ok(())
    }
}

fn validate_elem_against_schema(
    elem: &XmlElem,
    schema: &YangSchemaNode,
    module_name: &str,
    allow_state_nodes: bool,
) -> Result<(), NetconfError> {
    if !allow_state_nodes && !schema.config {
        return Err(NetconfError::invalid_value(format!(
            "Cannot modify or validate read-only 'config false' state node '<{}>' in module '{module_name}'",
            elem.name
        )));
    }
    match schema.kind {
        YangNodeKind::Leaf => {
            let val = elem.text.trim();
            if let Some(ref lt) = schema.leaf_type {
                match lt {
                    YangLeafType::Enumeration(allowed) => {
                        if !allowed.iter().any(|a| a == val) {
                            return Err(NetconfError::invalid_value(format!(
                                "Invalid value '{val}' for YANG 1.1 enumeration leaf '<{}>' in '{module_name}' (allowed: {:?})",
                                elem.name, allowed
                            )));
                        }
                    }
                    YangLeafType::Boolean => {
                        if val != "true" && val != "false" {
                            return Err(NetconfError::invalid_value(format!(
                                "Invalid boolean value '{val}' for leaf '<{}>'",
                                elem.name
                            )));
                        }
                    }
                    YangLeafType::Uint32 => {
                        if val.parse::<u32>().is_err() {
                            return Err(NetconfError::invalid_value(format!(
                                "Invalid uint32 value '{val}' for leaf '<{}>'",
                                elem.name
                            )));
                        }
                    }
                    YangLeafType::Uint64 => {
                        if val.parse::<u64>().is_err() {
                            return Err(NetconfError::invalid_value(format!(
                                "Invalid uint64 value '{val}' for leaf '<{}>'",
                                elem.name
                            )));
                        }
                    }
                    YangLeafType::String => {}
                }
            }
        }
        YangNodeKind::List | YangNodeKind::Container => {
            if schema.kind == YangNodeKind::List {
                if let Some(ref key_group) = schema.key {
                    for key_leaf in key_group.split_whitespace() {
                        let found = elem
                            .children
                            .iter()
                            .any(|c| c.name == key_leaf && !c.text.trim().is_empty());
                        if !found {
                            return Err(NetconfError::invalid_value(format!(
                                "Missing mandatory list key '<{key_leaf}>' on '<{}>' in '{module_name}'",
                                elem.name
                            )));
                        }
                    }
                }
            }
            for child in &elem.children {
                let Some(child_schema) = schema.children.get(&child.name) else {
                    return Err(NetconfError::invalid_value(format!(
                        "Unknown child element '<{}>' inside '<{}>' (YANG module '{module_name}')",
                        child.name, elem.name
                    )));
                };
                validate_elem_against_schema(child, child_schema, module_name, allow_state_nodes)?;
            }
        }
    }
    Ok(())
}

// ============================================================================
// Pure-Rust YANG 1.1 Tokenizer & Recursive-Descent Schema Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum YangTok {
    Word(String),
    LBrace,
    RBrace,
    Semi,
}

fn tokenize_yang(src: &str) -> Vec<YangTok> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() || c == b'+' {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        match c {
            b'{' => {
                out.push(YangTok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(YangTok::RBrace);
                i += 1;
            }
            b';' => {
                out.push(YangTok::Semi);
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = c;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                out.push(YangTok::Word(s));
                if i < bytes.len() {
                    i += 1;
                }
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'{' | b'}' | b';' | b'"' | b'\'')
                {
                    i += 1;
                }
                let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                out.push(YangTok::Word(s));
            }
        }
    }
    out
}

pub fn parse_yang_module(raw: &str) -> anyhow::Result<YangModuleMeta> {
    let toks = tokenize_yang(raw);
    let mut pos = 0usize;
    if toks.get(pos) != Some(&YangTok::Word("module".to_string())) {
        anyhow::bail!("Expected 'module' keyword at start of YANG file");
    }
    pos += 1;
    let name = next_word(&toks, &mut pos)?;
    expect_tok(&toks, &mut pos, &YangTok::LBrace)?;

    let mut yang_version = "1".to_string();
    let mut namespace = String::new();
    let mut prefix = String::new();
    let mut revision = "1970-01-01".to_string();
    let mut root_nodes = BTreeMap::new();

    while pos < toks.len() && toks[pos] != YangTok::RBrace {
        let kw = next_word(&toks, &mut pos)?;
        match kw.as_str() {
            "yang-version" => {
                yang_version = next_word(&toks, &mut pos)?;
                skip_stmt_end(&toks, &mut pos);
            }
            "namespace" => {
                namespace = next_word(&toks, &mut pos)?;
                skip_stmt_end(&toks, &mut pos);
            }
            "prefix" => {
                prefix = next_word(&toks, &mut pos)?;
                skip_stmt_end(&toks, &mut pos);
            }
            "revision" => {
                let rev = next_word(&toks, &mut pos)?;
                if revision == "1970-01-01" || rev > revision {
                    revision = rev;
                }
                skip_stmt_end(&toks, &mut pos);
            }
            "container" | "list" | "leaf" => {
                let node = parse_schema_node(&kw, &toks, &mut pos, true)?;
                root_nodes.insert(node.name.clone(), node);
            }
            _ => {
                skip_rest_of_stmt(&toks, &mut pos);
            }
        }
    }

    Ok(YangModuleMeta {
        name,
        revision,
        namespace,
        prefix,
        yang_version,
        raw_yang: raw.to_string(),
        root_nodes,
    })
}

fn parse_schema_node(
    kw: &str,
    toks: &[YangTok],
    pos: &mut usize,
    inherited_config: bool,
) -> anyhow::Result<YangSchemaNode> {
    let name = next_word(toks, pos)?;
    let kind = match kw {
        "container" => YangNodeKind::Container,
        "list" => YangNodeKind::List,
        _ => YangNodeKind::Leaf,
    };
    let mut config = inherited_config;
    let mut key = None;
    let mut leaf_type = None;
    let mut children = BTreeMap::new();

    if toks.get(*pos) == Some(&YangTok::Semi) {
        *pos += 1;
        return Ok(YangSchemaNode {
            name,
            kind,
            config,
            key,
            leaf_type,
            children,
        });
    }
    expect_tok(toks, pos, &YangTok::LBrace)?;
    while *pos < toks.len() && toks[*pos] != YangTok::RBrace {
        let sub = next_word(toks, pos)?;
        match sub.as_str() {
            "config" => {
                let v = next_word(toks, pos)?;
                config = v != "false";
                skip_stmt_end(toks, pos);
            }
            "key" => {
                key = Some(next_word(toks, pos)?);
                skip_stmt_end(toks, pos);
            }
            "type" => {
                let tname = next_word(toks, pos)?;
                if tname == "enumeration" && toks.get(*pos) == Some(&YangTok::LBrace) {
                    *pos += 1;
                    let mut enums = Vec::new();
                    while *pos < toks.len() && toks[*pos] != YangTok::RBrace {
                        let ekw = next_word(toks, pos)?;
                        if ekw == "enum" {
                            enums.push(next_word(toks, pos)?);
                        }
                        skip_rest_of_stmt(toks, pos);
                    }
                    if toks.get(*pos) == Some(&YangTok::RBrace) {
                        *pos += 1;
                    }
                    leaf_type = Some(YangLeafType::Enumeration(enums));
                } else {
                    leaf_type = Some(match tname.as_str() {
                        "boolean" => YangLeafType::Boolean,
                        "uint32" | "uint16" | "uint8" => YangLeafType::Uint32,
                        "uint64" => YangLeafType::Uint64,
                        _ => YangLeafType::String,
                    });
                    skip_stmt_end(toks, pos);
                }
            }
            "container" | "list" | "leaf" => {
                let child = parse_schema_node(&sub, toks, pos, config)?;
                children.insert(child.name.clone(), child);
            }
            _ => {
                skip_rest_of_stmt(toks, pos);
            }
        }
    }
    if toks.get(*pos) == Some(&YangTok::RBrace) {
        *pos += 1;
    }
    Ok(YangSchemaNode {
        name,
        kind,
        config,
        key,
        leaf_type,
        children,
    })
}

fn next_word(toks: &[YangTok], pos: &mut usize) -> anyhow::Result<String> {
    match toks.get(*pos) {
        Some(YangTok::Word(w)) => {
            *pos += 1;
            Ok(w.clone())
        }
        other => anyhow::bail!("Unexpected YANG token at {pos}: {other:?}"),
    }
}

fn expect_tok(toks: &[YangTok], pos: &mut usize, expected: &YangTok) -> anyhow::Result<()> {
    if toks.get(*pos) == Some(expected) {
        *pos += 1;
        Ok(())
    } else {
        anyhow::bail!("Expected {expected:?} at token {pos}, got {:?}", toks.get(*pos))
    }
}

fn skip_stmt_end(toks: &[YangTok], pos: &mut usize) {
    if toks.get(*pos) == Some(&YangTok::Semi) {
        *pos += 1;
    } else if toks.get(*pos) == Some(&YangTok::LBrace) {
        skip_brace_block(toks, pos);
    }
}

fn skip_rest_of_stmt(toks: &[YangTok], pos: &mut usize) {
    while *pos < toks.len() {
        match toks[*pos] {
            YangTok::Semi => {
                *pos += 1;
                break;
            }
            YangTok::LBrace => {
                skip_brace_block(toks, pos);
                break;
            }
            YangTok::RBrace => break,
            YangTok::Word(_) => *pos += 1,
        }
    }
}

fn skip_brace_block(toks: &[YangTok], pos: &mut usize) {
    if toks.get(*pos) != Some(&YangTok::LBrace) {
        return;
    }
    *pos += 1;
    let mut depth = 1usize;
    while *pos < toks.len() && depth > 0 {
        match toks[*pos] {
            YangTok::LBrace => depth += 1,
            YangTok::RBrace => depth -= 1,
            _ => {}
        }
        *pos += 1;
    }
}

// ============================================================================
// Lightweight XML DOM + XPath 1.0 & Subtree Filtering Engine (:xpath:1.0)
// ============================================================================

#[derive(Debug, Clone)]
pub struct XmlElem {
    pub name: String,
    pub namespace: Option<String>,
    pub raw_attrs: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<XmlElem>,
}

impl XmlElem {
    pub fn to_xml(&self) -> String {
        let mut open = format!("<{}", self.name);
        for (k, v) in &self.raw_attrs {
            open.push_str(&format!(" {}=\"{}\"", k, xml_escape(v)));
        }
        if self.children.is_empty() && self.text.is_empty() {
            open.push_str("/>");
            return open;
        }
        open.push('>');
        if !self.text.is_empty() {
            open.push_str(&xml_escape(&self.text));
        }
        for c in &self.children {
            open.push_str(&c.to_xml());
        }
        open.push_str(&format!("</{}>", self.name));
        open
    }
}

fn strip_prefix(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

pub fn parse_xml_forest(xml: &str) -> Result<Vec<XmlElem>, NetconfError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<XmlElem> = Vec::new();
    let mut roots: Vec<XmlElem> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let elem = build_elem_from_start(&e, stack.last().and_then(|p| p.namespace.clone()));
                stack.push(elem);
            }
            Ok(Event::Empty(e)) => {
                let elem = build_elem_from_start(&e, stack.last().and_then(|p| p.namespace.clone()));
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(elem);
                } else {
                    roots.push(elem);
                }
            }
            Ok(Event::Text(t)) => {
                let txt = t
                    .unescape()
                    .map_err(|e| NetconfError::invalid_value(format!("Malformed XML text: {e}")))?
                    .into_owned();
                if let Some(curr) = stack.last_mut() {
                    curr.text.push_str(&txt);
                }
            }
            Ok(Event::End(_)) => {
                if let Some(done) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(done);
                    } else {
                        roots.push(done);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(NetconfError::invalid_value(format!("Malformed XML: {e}")));
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(NetconfError::invalid_value("Unclosed XML tags in payload"));
    }
    Ok(roots)
}

fn build_elem_from_start(e: &BytesStart<'_>, inherited_ns: Option<String>) -> XmlElem {
    let raw_tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
    let name = strip_prefix(&raw_tag).to_string();
    let mut ns = inherited_ns;
    let mut raw_attrs = Vec::new();
    for attr in e.attributes().flatten() {
        let k = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
        let v = String::from_utf8_lossy(&attr.value).into_owned();
        if k == "xmlns" {
            ns = Some(v.clone());
        }
        raw_attrs.push((k, v));
    }
    XmlElem {
        name,
        namespace: ns,
        raw_attrs,
        text: String::new(),
        children: Vec::new(),
    }
}

#[derive(Debug, Clone)]
struct XPathStep {
    descendant: bool,
    node_name: String, // "*" or local element name
    predicates: Vec<(Vec<String>, String)>, // (relative path, expected value)
}

fn parse_xpath_branch(branch: &str) -> Result<Vec<XPathStep>, NetconfError> {
    let s = branch.trim();
    if s.is_empty() {
        return Err(NetconfError::invalid_value("Empty XPath expression"));
    }
    if s == "/" || s == "//*" || s == "/*" {
        return Ok(vec![XPathStep {
            descendant: s.starts_with("//"),
            node_name: "*".to_string(),
            predicates: Vec::new(),
        }]);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut steps = Vec::new();

    while i < bytes.len() {
        let mut descendant = false;
        if bytes[i] == b'/' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'/' {
                descendant = true;
                i += 1;
            }
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'/' && bytes[i] != b'[' {
            i += 1;
        }
        let raw_name = std::str::from_utf8(&bytes[start..i])
            .unwrap_or("")
            .trim();
        if raw_name.is_empty() {
            return Err(NetconfError::invalid_value(format!(
                "Invalid XPath step in '{branch}'"
            )));
        }
        let node_name = strip_prefix(raw_name).to_string();
        let mut predicates = Vec::new();

        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
            let pred_start = i;
            let mut in_quote: Option<u8> = None;
            while i < bytes.len() {
                match (in_quote, bytes[i]) {
                    (Some(q), c) if c == q => in_quote = None,
                    (None, b'\'') => in_quote = Some(b'\''),
                    (None, b'"') => in_quote = Some(b'"'),
                    (None, b']') => break,
                    _ => {}
                }
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b']' {
                return Err(NetconfError::invalid_value(format!(
                    "Unclosed XPath predicate in '{branch}'"
                )));
            }
            let pred_raw = std::str::from_utf8(&bytes[pred_start..i]).unwrap_or("").trim();
            i += 1;
            let Some((lhs, rhs)) = pred_raw.split_once('=') else {
                return Err(NetconfError::invalid_value(format!(
                    "Unsupported XPath predicate '{pred_raw}' in '{branch}'"
                )));
            };
            let rel_path: Vec<String> = lhs
                .trim()
                .split('/')
                .filter(|seg| !seg.is_empty() && *seg != ".")
                .map(|seg| strip_prefix(seg.trim()).to_string())
                .collect();
            let val = rhs.trim().trim_matches('\'').trim_matches('"').to_string();
            predicates.push((rel_path, val));
        }

        steps.push(XPathStep {
            descendant,
            node_name,
            predicates,
        });
    }
    Ok(steps)
}

fn eval_rel_path_matches(elem: &XmlElem, rel: &[String], expected: &str) -> bool {
    if rel.is_empty() {
        return elem.text.trim() == expected;
    }
    for child in &elem.children {
        if child.name == rel[0] && eval_rel_path_matches(child, &rel[1..], expected) {
            return true;
        }
    }
    false
}

fn step_matches_elem(step: &XPathStep, elem: &XmlElem) -> bool {
    if step.node_name != "*" && step.node_name != elem.name {
        return false;
    }
    step.predicates
        .iter()
        .all(|(rel, exp)| eval_rel_path_matches(elem, rel, exp))
}

fn filter_elem_by_steps(elem: &XmlElem, steps: &[XPathStep]) -> Option<XmlElem> {
    if steps.is_empty() {
        return Some(elem.clone());
    }
    let first = &steps[0];
    let mut matched_here = None;

    if step_matches_elem(first, elem) {
        if steps.len() == 1 {
            return Some(elem.clone());
        }
        let mut kept_children = Vec::new();
        for c in &elem.children {
            if let Some(fc) = filter_elem_by_steps(c, &steps[1..]) {
                kept_children.push(fc);
            }
        }
        if !kept_children.is_empty() {
            let mut copy = elem.clone();
            copy.children = kept_children;
            matched_here = Some(copy);
        }
    }

    if matched_here.is_none() && first.descendant {
        let mut kept_children = Vec::new();
        for c in &elem.children {
            if let Some(fc) = filter_elem_by_steps(c, steps) {
                kept_children.push(fc);
            }
        }
        if !kept_children.is_empty() {
            let mut copy = elem.clone();
            copy.children = kept_children;
            matched_here = Some(copy);
        }
    }

    matched_here
}

/// Apply an RFC 6241 `:xpath:1.0` expression (including union `|`, `//` descendant, and `[k='v']` predicates)
/// to a rendered XML datastore forest, preserving ancestor container wrappers and namespaces.
pub fn apply_xpath_filter(xml: &str, xpath: &str) -> Result<String, NetconfError> {
    let forest = parse_xml_forest(xml)?;
    let branches: Vec<&str> = xpath.split('|').map(|b| b.trim()).filter(|b| !b.is_empty()).collect();
    if branches.is_empty() {
        return Err(NetconfError::invalid_value("Empty XPath select attribute"));
    }
    let mut parsed_branches = Vec::new();
    for b in branches {
        parsed_branches.push(parse_xpath_branch(b)?);
    }

    let mut out = String::new();
    let mut emitted_dedup = BTreeSet::new();
    for root in &forest {
        for steps in &parsed_branches {
            if let Some(filtered) = filter_elem_by_steps(root, steps) {
                let rendered = filtered.to_xml();
                if emitted_dedup.insert(rendered.clone()) {
                    out.push_str(&rendered);
                }
            }
        }
    }
    Ok(out)
}

/// Apply an RFC 6241 §6 subtree filter to a rendered XML datastore forest.
pub fn apply_subtree_filter(xml: &str, filter_xml: &str) -> Result<String, NetconfError> {
    if filter_xml.trim().is_empty() {
        return Ok(String::new());
    }
    let data_forest = parse_xml_forest(xml)?;
    let filter_forest = parse_xml_forest(filter_xml)?;
    let mut out = String::new();
    for fnode in &filter_forest {
        for dnode in &data_forest {
            if let Some(matched) = match_subtree_node(dnode, fnode) {
                out.push_str(&matched.to_xml());
            }
        }
    }
    Ok(out)
}

fn match_subtree_node(data: &XmlElem, filt: &XmlElem) -> Option<XmlElem> {
    if data.name != filt.name {
        return None;
    }
    if let Some(ref fns) = filt.namespace {
        if let Some(ref dns) = data.namespace {
            if fns != dns {
                return None;
            }
        }
    }
    // RFC 6241 §6.2.5: Content match nodes (filter children with non-empty text) must all match
    let mut content_matches = Vec::new();
    let mut selection_children = Vec::new();
    for fc in &filt.children {
        if fc.children.is_empty() && !fc.text.trim().is_empty() {
            content_matches.push(fc);
        } else {
            selection_children.push(fc);
        }
    }
    for cm in &content_matches {
        let ok = data
            .children
            .iter()
            .any(|dc| dc.name == cm.name && dc.text.trim() == cm.text.trim());
        if !ok {
            return None;
        }
    }
    // Containment node with no selection children returns the entire matched subtree
    if selection_children.is_empty() {
        if !filt.text.trim().is_empty() && data.text.trim() != filt.text.trim() {
            return None;
        }
        return Some(data.clone());
    }
    let mut kept = Vec::new();
    // Always preserve matched content-match sibling leaves (such as <id>) alongside selected subtrees
    for dc in &data.children {
        if content_matches.iter().any(|cm| cm.name == dc.name) {
            kept.push(dc.clone());
            continue;
        }
        for sc in &selection_children {
            if let Some(m) = match_subtree_node(dc, sc) {
                kept.push(m);
                break;
            }
        }
    }
    if kept.len() <= content_matches.len() && !selection_children.is_empty() {
        return None;
    }
    let mut copy = data.clone();
    copy.children = kept;
    Some(copy)
}

/// Check whether a target path string (e.g. `/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']/attributes/administrativeState`)
/// matches a YANG-Push or NACM XPath filter expression.
pub fn target_path_matches_xpath(target_path: &str, xpath_opt: Option<&str>) -> bool {
    let Some(xpath) = xpath_opt else {
        return true;
    };
    let xp = xpath.trim();
    if xp.is_empty() || xp == "/" || xp == "/*" || xp == "//*" {
        return true;
    }
    let Ok(steps) = parse_xpath_branch(xp) else {
        return false;
    };
    let norm_target: Vec<&str> = target_path
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    for step in &steps {
        if step.node_name != "*" {
            let found_seg = norm_target.iter().find(|seg| {
                let base = seg.split('[').next().unwrap_or(seg);
                strip_prefix(base) == step.node_name
            });
            let Some(seg) = found_seg else {
                return false;
            };
            for (rel, exp) in &step.predicates {
                if rel.len() == 1 && rel[0] == "id" {
                    let needle1 = format!("[id='{exp}']");
                    let needle2 = format!("[id=\"{exp}\"]");
                    if !seg.contains(&needle1) && !seg.contains(&needle2) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_yang11_registry_validates_schemas_and_serves_get_schema() {
        let reg = YangRegistry::default_embedded();
        assert!(reg.modules().len() >= 10);
        assert!(reg.content_id().starts_with("o1-ylib-"));

        let ylib = reg.render_yang_library_xml();
        assert!(ylib.contains("<name>mgunjan-nrcellcu</name>"));
        assert!(ylib.contains("<name>mgunjan-sync-example</name>"));
        assert!(ylib.contains("<datastore><name>ds:operational</name>"));

        let schema_xml = reg
            .get_schema("mgunjan-nrcellcu", Some("2026-11-27"), Some("yang"))
            .unwrap();
        assert!(schema_xml.contains("yang-version 1.1;"));
        assert!(schema_xml.contains("list NRCellCU"));

        // Valid O-DU + author sync example config passes validation
        let valid_cfg = "<managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                           <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                         </managed-element>\
                         <sync xmlns=\"urn:mgunjan:o1-netconfd-rs:sync-example:1.0\"><ptp-config><domain-number>24</domain-number><ptp-profile>G_8275_1</ptp-profile></ptp-config></sync>";
        assert!(reg.validate_xml_payload(valid_cfg, false).is_ok());

        // Invalid enum value is rejected
        let bad_enum = "<managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                          <NRCellDU><id>cell-1</id><attributes><administrativeState>BOGUS</administrativeState></attributes></NRCellDU>\
                        </managed-element>";
        assert!(reg.validate_xml_payload(bad_enum, false).is_err());

        // Writing a 'config false' node (operationalState) in config mode is rejected!
        let ro_write = "<managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                          <NRCellDU><id>cell-1</id><attributes><operationalState>ENABLED</operationalState></attributes></NRCellDU>\
                        </managed-element>";
        assert!(reg.validate_xml_payload(ro_write, false).is_err());
        assert!(reg.validate_xml_payload(ro_write, true).is_ok());
    }

    #[test]
    fn xpath_and_subtree_filters_select_exact_cells() {
        let doc = "<managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                     <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                     <NRCellDU><id>cell-2</id><attributes><administrativeState>LOCKED</administrativeState></attributes></NRCellDU>\
                   </managed-element>";

        let xp = apply_xpath_filter(doc, "//NRCellDU[id='cell-2']").unwrap();
        assert!(xp.contains("<id>cell-2</id>"));
        assert!(!xp.contains("<id>cell-1</id>"));

        let sub = apply_subtree_filter(
            doc,
            "<managed-element xmlns=\"urn:demo:o1:nrcelldu\"><NRCellDU><id>cell-1</id><attributes/></NRCellDU></managed-element>",
        )
        .unwrap();
        assert!(sub.contains("<id>cell-1</id>"));
        assert!(!sub.contains("<id>cell-2</id>"));
    }
}
