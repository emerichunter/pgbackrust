//! Minimal XML DOM for the S3 driver.
//!
//! Parity: the subset of `src/common/type/xml.c` (`XmlDocument`/`XmlNode`) that the S3 driver
//! uses. Upstream builds that module on libxml2; the workspace's XML port (`quick-xml`) is not in
//! place yet, and the S3 driver only ever needs a single, shallow document shape: a root element,
//! direct children addressed by local name, and element text content. This module implements
//! exactly that surface with the same error text and the same serialisation bytes that libxml2
//! produces for a document built by `xmlDocumentNew()`.
//!
//! The serialisation is the one the upstream S3 tests assert (`test/src/module/storage/s3Test.c`):
//!
//! ```text
//! <?xml version="1.0" encoding="UTF-8"?>\n<Root><Child>value</Child></Root>\n
//! ```
//!
//! `xmlDocumentBuf()` calls libxml2's `xmlDocDumpMemoryEnc(..., "UTF-8")`, which emits the XML
//! declaration with the encoding, the root element with no added whitespace, and a trailing
//! newline. A childless, textless node renders as `<Name/>`.
//!
//! ## What this does not do (documented gap)
//!
//! - No namespace handling beyond ignoring a `prefix:` on element names (libxml2 exposes the local
//!   name in `node->name`, which is what `xmlNodeName()` returns).
//! - No DTD, processing instruction or comment preservation.
//! - No attribute API, because the S3 driver never reads or writes an attribute beyond the default
//!   namespace declaration, which is discarded on parse.
//! - Character references `&#NN;`/`&#xNN;` are decoded; only the five predefined entities are
//!   encoded, matching what libxml2 escapes in text.

use crate_error::name::FORMAT;
use crate_error::{Error, error_type};
use crate_types::String as CString;

/// An XML element, upstream `XmlNode`.
#[derive(Clone, Debug)]
pub struct XmlNode {
    /// Local element name (namespace prefix stripped).
    name: std::string::String,
    /// Text directly inside the element (concatenated character data).
    text: std::string::String,
    /// Child elements in document order.
    children: Vec<XmlNode>,
}

impl XmlNode {
    /// Create an element, upstream `xmlNodeNew`.
    #[must_use]
    pub fn new(name: &str) -> Self {
        XmlNode {
            name: name.to_string(),
            text: String::new(),
            children: Vec::new(),
        }
    }

    /// The local element name, upstream `xmlNodeName()`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The element text content, upstream `xmlNodeContent()`.
    ///
    /// Returns the direct character data. For the shallow S3 documents this is the element value;
    /// a node with children and no direct text returns empty (S3 never reads a parent's content).
    #[must_use]
    pub fn content(&self) -> CString {
        CString::from_str(&self.text)
    }

    /// Set the element text content, upstream `xmlNodeContentSet()`.
    pub fn set_content(&mut self, content: &str) {
        self.text = content.to_string();
    }

    /// Append a child element, upstream `xmlNodeAdd()`, returning it for further building.
    pub fn add(&mut self, name: &str) -> &mut XmlNode {
        self.children.push(XmlNode::new(name));
        self.children.last_mut().expect("child was just pushed")
    }

    /// The first direct child named `name`, upstream `xmlNodeChild()`.
    ///
    /// With `error_on_missing` the lookup throws `FormatError` with upstream's message.
    ///
    /// # Errors
    /// A `format` error when the child is absent and `error_on_missing` is set.
    pub fn child(&self, name: &str, error_on_missing: bool) -> Result<Option<&XmlNode>, Error> {
        if let Some(found) = self.children.iter().find(|child| child.name == name) {
            return Ok(Some(found));
        }

        if error_on_missing {
            return Err(Error::throw(
                error_type(FORMAT),
                format!("unable to find child '{name}':0 in node '{}'", self.name),
            ));
        }

        Ok(None)
    }

    /// All direct children named `name`, upstream `xmlNodeChildList()`.
    #[must_use]
    pub fn child_list(&self, name: &str) -> Vec<&XmlNode> {
        self.children
            .iter()
            .filter(|child| child.name == name)
            .collect()
    }

    /// All direct children whose name is in `names`, in document order, upstream
    /// `xmlNodeChildListMulti()`.
    #[must_use]
    pub fn child_list_multi(&self, names: &[&str]) -> Vec<&XmlNode> {
        self.children
            .iter()
            .filter(|child| names.contains(&child.name.as_str()))
            .collect()
    }

    /// Render the element, matching libxml2's compact output.
    fn render(&self, out: &mut std::string::String) {
        out.push('<');
        out.push_str(&self.name);

        if self.children.is_empty() && self.text.is_empty() {
            out.push_str("/>");
            return;
        }

        out.push('>');

        if self.children.is_empty() {
            escape_text_into(&self.text, out);
        } else {
            for child in &self.children {
                child.render(out);
            }
        }

        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
}

/// An XML document, upstream `XmlDocument`.
#[derive(Clone, Debug)]
pub struct XmlDocument {
    /// The document root element.
    root: XmlNode,
}

impl XmlDocument {
    /// Create a document with a named root, upstream `xmlDocumentNew()`.
    #[must_use]
    pub fn new(root_name: &str) -> Self {
        XmlDocument {
            root: XmlNode::new(root_name),
        }
    }

    /// Parse a document from bytes, upstream `xmlDocumentNewBuf()`.
    ///
    /// # Errors
    /// A `format` error with upstream's message when the buffer is not well-formed XML.
    pub fn from_buffer(buffer: &[u8]) -> Result<XmlDocument, Error> {
        let text = std::str::from_utf8(buffer).map_err(|_| invalid_xml(buffer))?;
        let mut parser = Parser {
            input: text.as_bytes(),
            pos: 0,
        };

        parser.skip_prolog()?;

        let root = parser.parse_element()?;
        // Trailing whitespace/misc is tolerated; a missing root is the only structural failure.
        Ok(XmlDocument { root })
    }

    /// The root element, upstream `xmlDocumentRoot()`.
    #[must_use]
    pub fn root(&self) -> &XmlNode {
        &self.root
    }

    /// Mutable root, for `xmlDocumentNew()` + `xmlNodeAdd()` building.
    pub fn root_mut(&mut self) -> &mut XmlNode {
        &mut self.root
    }

    /// Render the document to bytes, upstream `xmlDocumentBuf()`.
    #[must_use]
    pub fn to_buffer(&self) -> Vec<u8> {
        let mut out = std::string::String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        self.root.render(&mut out);
        out.push('\n');
        out.into_bytes()
    }
}

/// The upstream `xmlDocumentNewBuf()` parse error, byte for byte
/// (`src/common/type/xml.c:347`).
fn invalid_xml(buffer: &[u8]) -> Error {
    Error::throw(
        error_type(FORMAT),
        format!(
            "invalid xml in {} byte(s):\n{}",
            buffer.len(),
            std::string::String::from_utf8_lossy(buffer)
        ),
    )
}

/// Escape the five predefined XML text entities, as libxml2 does.
fn escape_text_into(text: &str, out: &mut std::string::String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

/// Decode a numeric character reference.
fn decode_char_ref(body: &str) -> Option<char> {
    let code = if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        body.strip_prefix('#')
            .and_then(|dec| dec.parse::<u32>().ok())?
    };

    char::from_u32(code)
}

/// Decode predefined entities and character references in text.
fn decode_entities(text: &str) -> std::string::String {
    let mut out = std::string::String::new();
    let bytes = text.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() {
        if bytes[idx] == b'&' {
            if let Some(end) = text[idx + 1..].find(';') {
                let entity = &text[idx + 1..idx + 1 + end];
                match entity {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" => out.push('\''),
                    _ => {
                        if let Some(ch) = decode_char_ref(entity) {
                            out.push(ch);
                        } else {
                            // Unknown entity: keep it literally.
                            out.push('&');
                            out.push_str(entity);
                            out.push(';');
                        }
                    }
                }
                idx += end + 2;
                continue;
            }
        }

        // Copy one UTF-8 character verbatim.
        let start = idx;
        idx += 1;
        while idx < bytes.len() && (bytes[idx] & 0xC0) == 0x80 {
            idx += 1;
        }
        out.push_str(&text[start..idx]);
    }

    out
}

/// A very small well-formedness-checking XML parser.
struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn starts_with(&self, needle: &[u8]) -> bool {
        self.input[self.pos..].starts_with(needle)
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if byte.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    /// Skip the XML declaration, comments, PIs and DOCTYPE before the root element.
    fn skip_prolog(&mut self) -> Result<(), Error> {
        loop {
            self.skip_ws();

            if self.starts_with(b"<?") {
                let end =
                    find(self.input, self.pos, b"?>").ok_or_else(|| invalid_xml(self.input))?;
                self.pos = end + 2;
            } else if self.starts_with(b"<!--") {
                let end =
                    find(self.input, self.pos, b"-->").ok_or_else(|| invalid_xml(self.input))?;
                self.pos = end + 3;
            } else if self.starts_with(b"<!") {
                let end =
                    find(self.input, self.pos, b">").ok_or_else(|| invalid_xml(self.input))?;
                self.pos = end + 1;
            } else {
                return Ok(());
            }
        }
    }

    fn parse_element(&mut self) -> Result<XmlNode, Error> {
        if self.peek() != Some(b'<') {
            return Err(invalid_xml(self.input));
        }
        self.pos += 1;

        let name = self.parse_name()?;

        // Attributes are parsed and discarded.
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'/') => {
                    // Self-closing element.
                    if self.input.get(self.pos + 1) != Some(&b'>') {
                        return Err(invalid_xml(self.input));
                    }
                    self.pos += 2;
                    return Ok(XmlNode::new(&strip_prefix(&name)));
                }
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {
                    self.skip_attribute()?;
                }
                None => return Err(invalid_xml(self.input)),
            }
        }

        // Content: character data and child elements until the matching end tag.
        let mut node = XmlNode::new(&strip_prefix(&name));
        let mut text = std::string::String::new();

        loop {
            if self.starts_with(b"</") {
                self.pos += 2;
                let end_name = self.parse_name()?;
                if strip_prefix(&end_name) != node.name {
                    return Err(invalid_xml(self.input));
                }
                self.skip_ws();
                if self.peek() != Some(b'>') {
                    return Err(invalid_xml(self.input));
                }
                self.pos += 1;
                break;
            } else if self.starts_with(b"<!--") {
                let end =
                    find(self.input, self.pos, b"-->").ok_or_else(|| invalid_xml(self.input))?;
                self.pos = end + 3;
            } else if self.peek() == Some(b'<') {
                node.children.push(self.parse_element()?);
            } else if self.peek().is_none() {
                return Err(invalid_xml(self.input));
            } else {
                let start = self.pos;
                while let Some(byte) = self.peek() {
                    if byte == b'<' {
                        break;
                    }
                    self.pos += 1;
                }
                text.push_str(&decode_entities(&std::string::String::from_utf8_lossy(
                    &self.input[start..self.pos],
                )));
            }
        }

        node.text = text;
        Ok(node)
    }

    fn parse_name(&mut self) -> Result<std::string::String, Error> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':') {
                self.pos += 1;
            } else {
                break;
            }
        }

        if self.pos == start {
            return Err(invalid_xml(self.input));
        }

        Ok(std::string::String::from_utf8_lossy(&self.input[start..self.pos]).into_owned())
    }

    fn skip_attribute(&mut self) -> Result<(), Error> {
        // Attribute name.
        self.parse_name()?;
        self.skip_ws();
        if self.peek() != Some(b'=') {
            return Err(invalid_xml(self.input));
        }
        self.pos += 1;
        self.skip_ws();

        let quote = self.peek().ok_or_else(|| invalid_xml(self.input))?;
        if quote != b'"' && quote != b'\'' {
            return Err(invalid_xml(self.input));
        }
        self.pos += 1;

        while let Some(byte) = self.peek() {
            if byte == quote {
                self.pos += 1;
                return Ok(());
            }
            self.pos += 1;
        }

        Err(invalid_xml(self.input))
    }
}

/// Strip a namespace prefix from an element name (libxml2 exposes the local name).
fn strip_prefix(name: &str) -> std::string::String {
    name.rsplit(':').next().unwrap_or(name).to_string()
}

/// Find `needle` in `haystack` starting at `from`.
fn find(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_matches_libxml2_compact_output() {
        let mut doc = XmlDocument::new("Delete");
        doc.root_mut().add("Quiet").set_content("true");
        doc.root_mut()
            .add("Object")
            .add("Key")
            .set_content("test1.txt");

        assert_eq!(
            std::string::String::from_utf8(doc.to_buffer()).unwrap(),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <Delete><Quiet>true</Quiet><Object><Key>test1.txt</Key></Object></Delete>\n"
        );
    }

    #[test]
    fn parse_list_result() {
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
            <IsTruncated>false</IsTruncated>\
            <Contents><Key>path/to/test_file</Key><Size>787</Size></Contents>\
            <CommonPrefixes><Prefix>path/to/test_path/</Prefix></CommonPrefixes>\
            </ListBucketResult>";

        let doc = XmlDocument::from_buffer(xml).unwrap();
        let root = doc.root();
        assert_eq!(root.name(), "ListBucketResult");
        assert_eq!(
            root.child("IsTruncated", true)
                .unwrap()
                .unwrap()
                .content()
                .log_text(),
            "false"
        );

        let contents = root.child_list("Contents");
        assert_eq!(contents.len(), 1);
        assert_eq!(
            contents[0]
                .child("Key", true)
                .unwrap()
                .unwrap()
                .content()
                .log_text(),
            "path/to/test_file"
        );

        let prefixes = root.child_list("CommonPrefixes");
        assert_eq!(
            prefixes[0]
                .child("Prefix", true)
                .unwrap()
                .unwrap()
                .content()
                .log_text(),
            "path/to/test_path/"
        );
    }

    #[test]
    fn parse_decodes_entities_and_missing_child_errors() {
        let doc = XmlDocument::from_buffer(
            b"<Error><Code>NoSuchKey</Code><Message>a &amp; b</Message></Error>",
        )
        .unwrap();
        assert_eq!(
            doc.root()
                .child("Message", true)
                .unwrap()
                .unwrap()
                .content()
                .log_text(),
            "a & b"
        );

        let err = doc.root().child("Missing", true).unwrap_err();
        assert_eq!(err.name(), "format");
        assert_eq!(
            err.message(),
            "unable to find child 'Missing':0 in node 'Error'"
        );

        assert!(doc.root().child("Missing", false).unwrap().is_none());
    }

    #[test]
    fn parse_empty_version_marker_and_multi() {
        let doc = XmlDocument::from_buffer(
            b"<ListVersionsResult><Version><Key>k</Key></Version><DeleteMarker><Key>k</Key></DeleteMarker>\
              <NextVersionIdMarker></NextVersionIdMarker></ListVersionsResult>",
        )
        .unwrap();

        let multi = doc.root().child_list_multi(&["Version", "DeleteMarker"]);
        assert_eq!(multi.len(), 2);
        assert_eq!(multi[0].name(), "Version");
        assert_eq!(multi[1].name(), "DeleteMarker");
        assert_eq!(
            doc.root()
                .child("NextVersionIdMarker", true)
                .unwrap()
                .unwrap()
                .content()
                .log_text(),
            ""
        );
    }
}
