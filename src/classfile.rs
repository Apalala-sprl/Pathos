//! Minimal reader of Java `.class` files: which classes a class refers to,
//! and which methods each of its methods invokes, with the source line when
//! the class was compiled with line numbers (the javac default).
//!
//! Only what the usage analysis needs is decoded: the constant pool, the
//! methods and their `Code` / `LineNumberTable` attributes. Malformed input
//! returns an error, never panics: archives come from images, not from us.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

/// One invocation in the bytecode of a method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// Calling method, `name` only (overloads are not told apart); empty
    /// for a method reference, whose holder is not recorded.
    pub caller: String,
    /// Source line of the call, when the class has a line number table.
    pub line: Option<u32>,
    /// Owner of the invoked method, internal form (`org/x/Foo`).
    pub owner: String,
    /// Invoked method name (`<init>` for a constructor).
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassFacts {
    /// This class, internal form (`acme/Web`).
    pub name: String,
    /// `SourceFile` attribute (`Web.java`).
    pub source_file: Option<String>,
    /// Every class named by the constant pool (types used, fields, calls),
    /// array and descriptor forms reduced to the class itself.
    pub refs: BTreeSet<String>,
    /// Invocations found in method bodies, in bytecode order, plus method
    /// references (`Foo::bar`) as calls of the method that holds them.
    pub calls: Vec<Call>,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.data.len());
        let Some(end) = end else { bail!("classe tronquée") };
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[derive(Clone, Debug)]
enum Constant {
    Empty,
    Utf8(String),
    Class(u16),
    /// Field, method or interface method: (class, name and type).
    Member(u16, u16),
    NameAndType(u16, u16),
    /// Method handle: referenced member.
    Handle(u16),
    MethodType(u16),
    Other,
}

struct Pool(Vec<Constant>);

impl Pool {
    fn get(&self, index: u16) -> Option<&Constant> {
        self.0.get(usize::from(index))
    }

    fn utf8(&self, index: u16) -> Option<&str> {
        match self.get(index) {
            Some(Constant::Utf8(s)) => Some(s),
            _ => None,
        }
    }

    fn class_name(&self, index: u16) -> Option<&str> {
        match self.get(index) {
            Some(Constant::Class(name)) => self.utf8(*name),
            _ => None,
        }
    }

    /// (owner, name) of a member reference.
    fn member(&self, index: u16) -> Option<(String, String)> {
        let Some(Constant::Member(class, nat)) = self.get(index) else { return None };
        let Some(Constant::NameAndType(name, _)) = self.get(*nat) else { return None };
        Some((element_class(self.class_name(*class)?)?.to_owned(), self.utf8(*name)?.to_owned()))
    }
}

fn read_pool(r: &mut Reader) -> Result<Pool> {
    let count = r.u16()?;
    let mut pool = vec![Constant::Empty];
    while pool.len() < usize::from(count) {
        let tag = r.u8()?;
        let c = match tag {
            1 => {
                let len = r.u16()?;
                Constant::Utf8(String::from_utf8_lossy(r.take(usize::from(len))?).into_owned())
            }
            3 | 4 => {
                r.take(4)?;
                Constant::Other
            }
            // Long and double take two slots.
            5 | 6 => {
                r.take(8)?;
                pool.push(Constant::Other);
                Constant::Empty
            }
            7 => Constant::Class(r.u16()?),
            8 | 19 | 20 => {
                r.take(2)?;
                Constant::Other
            }
            9..=11 => Constant::Member(r.u16()?, r.u16()?),
            12 => Constant::NameAndType(r.u16()?, r.u16()?),
            15 => {
                r.take(1)?;
                Constant::Handle(r.u16()?)
            }
            16 => Constant::MethodType(r.u16()?),
            17 | 18 => {
                r.take(4)?;
                Constant::Other
            }
            other => bail!("constante de type {other} inconnue"),
        };
        pool.push(c);
    }
    pool.truncate(usize::from(count));
    Ok(Pool(pool))
}

/// `[[Lorg/x/Foo;` → `org/x/Foo`; primitive arrays → `None`.
fn element_class(name: &str) -> Option<&str> {
    let trimmed = name.trim_start_matches('[');
    if trimmed.len() == name.len() {
        return Some(name);
    }
    trimmed.strip_prefix('L').and_then(|s| s.strip_suffix(';'))
}

/// Classes named in a descriptor: `(Lorg/x/A;I)[Lorg/x/B;` → A, B.
fn descriptor_classes(desc: &str, out: &mut BTreeSet<String>) {
    let mut rest = desc;
    while let Some(start) = rest.find('L') {
        let after = &rest[start + 1..];
        let Some(end) = after.find(';') else { break };
        let name = &after[..end];
        if !name.is_empty() && !name.contains(['(', ')', '[']) {
            out.insert(name.to_owned());
        }
        rest = &after[end + 1..];
    }
}

/// Length of the instruction at `pc`, `None` for an unknown opcode.
fn instruction_len(code: &[u8], pc: usize) -> Option<usize> {
    let op = *code.get(pc)?;
    let fixed = match op {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
        0x11 | 0x13 | 0x14 | 0x84 | 0x99..=0xa8 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => 3,
        0xc5 => 4,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0x00..=0x0f | 0x1a..=0x35 | 0x3b..=0x83 | 0x85..=0x98 | 0xac..=0xb1 | 0xbe | 0xbf | 0xc2 | 0xc3 => 1,
        0xc4 => return Some(if *code.get(pc + 1)? == 0x84 { 6 } else { 4 }),
        0xaa | 0xab => {
            let base = pc + 1 + (3 - pc % 4);
            let word = |at: usize| -> Option<i64> {
                let b = code.get(at..at + 4)?;
                Some(i64::from(i32::from_be_bytes([b[0], b[1], b[2], b[3]])))
            };
            let tail = if op == 0xaa {
                let (low, high) = (word(base + 4)?, word(base + 8)?);
                12 + usize::try_from((high - low + 1).checked_mul(4)?).ok()?
            } else {
                8 + usize::try_from(word(base + 4)?.checked_mul(8)?).ok()?
            };
            return Some(base - pc + tail);
        }
        _ => return None,
    };
    Some(fixed)
}

/// Line of `pc` in a line number table sorted by start pc.
fn line_at(table: &[(u16, u16)], pc: usize) -> Option<u32> {
    table.iter().take_while(|(start, _)| usize::from(*start) <= pc).last().map(|(_, line)| u32::from(*line))
}

fn skip_attributes(r: &mut Reader) -> Result<()> {
    for _ in 0..r.u16()? {
        r.u16()?;
        let len = r.u32()?;
        r.take(len as usize)?;
    }
    Ok(())
}

pub fn parse(data: &[u8]) -> Result<ClassFacts> {
    let mut r = Reader::new(data);
    if r.u32()? != 0xCAFE_BABE {
        bail!("pas une classe Java");
    }
    r.take(4)?;
    let pool = read_pool(&mut r)?;
    r.u16()?;
    let this = r.u16()?;
    let mut facts = ClassFacts { name: pool.class_name(this).unwrap_or_default().to_owned(), ..Default::default() };
    r.u16()?;
    for _ in 0..r.u16()? {
        r.u16()?;
    }

    // Fields: their types are references too.
    let mut descriptors = Vec::new();
    for _ in 0..r.u16()? {
        r.take(4)?;
        descriptors.push(r.u16()?);
        skip_attributes(&mut r)?;
    }

    for _ in 0..r.u16()? {
        r.u16()?;
        let name = pool.utf8(r.u16()?).unwrap_or_default().to_owned();
        descriptors.push(r.u16()?);
        for _ in 0..r.u16()? {
            let attr = pool.utf8(r.u16()?).unwrap_or_default().to_owned();
            let len = r.u32()? as usize;
            let body = r.take(len)?;
            if attr == "Code" {
                method_calls(&pool, &name, body, &mut facts.calls)?;
            }
        }
    }

    for _ in 0..r.u16()? {
        let attr = pool.utf8(r.u16()?).unwrap_or_default().to_owned();
        let len = r.u32()? as usize;
        let body = r.take(len)?;
        if attr == "SourceFile" && body.len() == 2 {
            facts.source_file = pool.utf8(u16::from_be_bytes([body[0], body[1]])).map(str::to_owned);
        }
    }

    for c in &pool.0 {
        match c {
            // Method references (`HttpClients::createDefault`) only appear as
            // method handles: no caller or line is known for them.
            Constant::Handle(member) => {
                if let Some((owner, name)) = pool.member(*member) {
                    facts.calls.push(Call { caller: String::new(), line: None, owner, name });
                }
            }
            Constant::Class(name) => {
                if let Some(class) = pool.utf8(*name).and_then(element_class) {
                    facts.refs.insert(class.to_owned());
                }
            }
            Constant::NameAndType(_, desc) | Constant::MethodType(desc) => {
                if let Some(desc) = pool.utf8(*desc) {
                    descriptor_classes(desc, &mut facts.refs);
                }
            }
            _ => {}
        }
    }
    for desc in descriptors {
        if let Some(desc) = pool.utf8(desc) {
            descriptor_classes(desc, &mut facts.refs);
        }
    }
    facts.refs.remove(&facts.name);
    Ok(facts)
}

/// Invocations of one method body (`Code` attribute).
fn method_calls(pool: &Pool, caller: &str, body: &[u8], out: &mut Vec<Call>) -> Result<()> {
    let mut r = Reader::new(body);
    r.take(4)?;
    let len = r.u32()? as usize;
    let code = r.take(len)?;
    let exceptions = r.u16()?;
    r.take(usize::from(exceptions) * 8)?;
    let mut lines: Vec<(u16, u16)> = Vec::new();
    for _ in 0..r.u16()? {
        let attr = pool.utf8(r.u16()?).unwrap_or_default();
        let len = r.u32()? as usize;
        let attr_body = r.take(len)?;
        if attr == "LineNumberTable" {
            let mut t = Reader::new(attr_body);
            for _ in 0..t.u16()? {
                lines.push((t.u16()?, t.u16()?));
            }
        }
    }
    lines.sort_unstable();

    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        if (0xb6..=0xba).contains(&op) && pc + 2 < code.len() {
            let index = u16::from_be_bytes([code[pc + 1], code[pc + 2]]);
            let line = line_at(&lines, pc);
            if op == 0xba {
                // invokedynamic: lambdas and method references point at
                // their target through the bootstrap arguments; those are
                // collected below from the method handles of the pool.
            } else if let Some((owner, name)) = pool.member(index) {
                out.push(Call { caller: caller.to_owned(), line, owner, name });
            }
        }
        let Some(step) = instruction_len(code, pc) else { bail!("instruction inconnue dans {caller}") };
        pc += step;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &[u8] = include_bytes!("testdata/Client.class");

    #[test]
    fn reads_references_calls_and_lines() {
        let facts = parse(CLIENT).unwrap();
        assert_eq!(facts.name, "acme/Client");
        assert_eq!(facts.source_file.as_deref(), Some("Client.java"));
        assert!(facts.refs.contains("org/apache/hc/client5/http/impl/classic/HttpClients"));
        assert!(facts.refs.contains("org/apache/hc/client5/http/impl/classic/CloseableHttpClient"));
        assert!(facts.refs.contains("java/util/function/Supplier"));
        assert!(!facts.refs.contains("acme/Client"));
        let create = facts.calls.iter().find(|c| c.name == "createDefault").unwrap();
        assert_eq!(create.caller, "make");
        assert_eq!(create.owner, "org/apache/hc/client5/http/impl/classic/HttpClients");
        assert_eq!(create.line, Some(11));
        // Past the lookupswitch, long/double constants: the walk stays aligned.
        let close = facts.calls.iter().find(|c| c.name == "close").unwrap();
        assert_eq!((close.caller.as_str(), close.line), ("other", Some(24)));
        assert!(facts.calls.iter().any(|c| c.name == "toUpperCase" && c.line == Some(17)));
    }

    #[test]
    fn method_references_come_from_handles() {
        let facts = parse(CLIENT).unwrap();
        let reference = facts.calls.iter().find(|c| c.name == "createSystem").unwrap();
        assert!(reference.caller.is_empty() && reference.line.is_none());
    }

    #[test]
    fn malformed_input_is_an_error() {
        assert!(parse(b"not a class").is_err());
        assert!(parse(&CLIENT[..200]).is_err());
        let mut broken = CLIENT.to_vec();
        broken[9] = 0xff; // constant pool count
        assert!(parse(&broken).is_err());
    }

    #[test]
    fn descriptors_and_arrays() {
        let mut out = BTreeSet::new();
        descriptor_classes("(Lorg/x/A;I[Lorg/x/B;)Ljava/lang/String;", &mut out);
        assert_eq!(out.into_iter().collect::<Vec<_>>(), ["java/lang/String", "org/x/A", "org/x/B"]);
        assert_eq!(element_class("[[Lorg/x/A;"), Some("org/x/A"));
        assert_eq!(element_class("[I"), None);
    }
}
