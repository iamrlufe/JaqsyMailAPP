//! Reads the small XML documents Exchange answers with (Autodiscover and
//! SOAP responses) into a tree, by local name: Exchange's namespace
//! prefixes differ between versions, so they are ignored.

use quick_xml::{Reader, events::Event};

const MAX_DEPTH: usize = 32;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Element {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<Element>,
}

impl Element {
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children
            .iter()
            .filter(move |child| child.name.eq_ignore_ascii_case(name))
    }

    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children
            .iter()
            .find(|child| child.name.eq_ignore_ascii_case(name))
    }

    /// The trimmed text of the first child called `name` that has any.
    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.children
            .iter()
            .filter(|child| child.name.eq_ignore_ascii_case(name))
            .map(|child| child.text.trim())
            .find(|text| !text.is_empty())
    }

    /// The child at the end of `path`, following the first match at each
    /// step.
    pub fn find(&self, path: &[&str]) -> Option<&Element> {
        path.iter()
            .try_fold(self, |element, name| element.child(name))
    }

    /// The first element called `name` anywhere below this one, depth first.
    pub fn descendant(&self, name: &str) -> Option<&Element> {
        self.children.iter().find_map(|child| {
            if child.name.eq_ignore_ascii_case(name) {
                Some(child)
            } else {
                child.descendant(name)
            }
        })
    }
}

fn local_name(name: &str) -> String {
    name.rsplit(':').next().unwrap_or_default().to_owned()
}

/// The document's root element, or `None` when `xml` isn't well-formed
/// within `max_bytes` and `max_elements`.
pub(crate) fn parse(xml: &str, max_bytes: usize, max_elements: usize) -> Option<Element> {
    if xml.len() > max_bytes {
        return None;
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<Element> = vec![Element::default()];
    let mut elements = 0;
    loop {
        let event = reader.read_event().ok()?;
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(start) | Event::Empty(start) => {
                elements += 1;
                if elements > max_elements || stack.len() > MAX_DEPTH {
                    return None;
                }
                let mut element = Element {
                    name: local_name(start.name().as_ref()),
                    ..Element::default()
                };
                for attribute in start.attributes().flatten() {
                    let key = attribute.key.as_ref();
                    // Namespace declarations aren't attributes of the data.
                    if key == "xmlns" || key.starts_with("xmlns:") {
                        continue;
                    }
                    let value = attribute
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .ok()?
                        .into_owned();
                    element.attributes.push((local_name(key), value));
                }
                if empty {
                    stack.last_mut()?.children.push(element);
                } else {
                    stack.push(element);
                }
            }
            Event::End(_) => {
                let element = stack.pop()?;
                stack.last_mut()?.children.push(element);
            }
            Event::Text(text) => stack.last_mut()?.text.push_str(&text.xml10_content()),
            Event::CData(text) => stack.last_mut()?.text.push_str(&text.into_inner()),
            Event::GeneralRef(reference) => {
                let text = &mut stack.last_mut()?.text;
                if let Some(ch) = reference.resolve_char_ref().ok()? {
                    text.push(ch);
                } else {
                    text.push_str(quick_xml::escape::resolve_predefined_entity(
                        reference.as_ref(),
                    )?);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if stack.len() != 1 {
        return None;
    }
    stack.pop()?.children.into_iter().next()
}

/// `text` with the five XML special characters escaped, for element text
/// and attribute values.
pub(crate) fn escape(text: &str) -> String {
    quick_xml::escape::escape(text).into_owned()
}
