use crate::model::{LockfilePackage, LockfileV3, PackageBin, PackageEngines};
use rnpm_core::manifest::BundledDependencies;
use rnpm_core::PlatformList;
use std::collections::BTreeMap;

struct FastLockfileScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> FastLockfileScanner<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = self.pos;
        if p < len && bytes[p] > b' ' {
            return;
        }
        while p < len {
            let b = bytes[p];
            if b > b' ' {
                break;
            }
            if b == b' ' || matches!(b, b'\n' | b'\r' | b'\t') {
                p += 1;
            } else {
                break;
            }
        }
        self.pos = p;
    }

    #[inline]
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn expect_byte(&mut self, expected: u8) -> Option<()> {
        if self.pos < self.bytes.len() && self.bytes[self.pos] == expected {
            self.pos += 1;
            return Some(());
        }
        self.skip_ws();
        if *self.bytes.get(self.pos)? == expected {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn read_escaped_str_slow(&mut self, quote_start: usize, escape_rel: usize) -> Option<String> {
        let start = quote_start + 1;
        let rest = &self.bytes[start..];
        let mut i = escape_rel;
        while i < rest.len() {
            let b = rest[i];
            if b == b'\\' {
                i += 2;
            } else if b == b'"' {
                let end = start + i + 1;
                let s: String = serde_json::from_slice(&self.bytes[quote_start..end]).ok()?;
                self.pos = end;
                return Some(s);
            } else if b < 0x20 {
                return None;
            } else {
                i += 1;
            }
        }
        None
    }

    #[inline(always)]
    fn read_str_cow(&mut self) -> Option<std::borrow::Cow<'a, str>> {
        self.skip_ws();
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        let quote_start = self.pos;
        let start = quote_start + 1;
        let rest = &self.bytes[start..];
        let idx = if rest.len() >= 8 {
            crate::model::find_first_json_escape(rest)?
        } else {
            let mut found = None;
            for (i, &b) in rest.iter().enumerate() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    found = Some(i);
                    break;
                }
            }
            found?
        };
        if rest[idx] == b'"' {
            self.pos = start + idx + 1;
            // SAFETY: `self.bytes` originates from a valid `&str`, and both boundaries are ASCII `"`.
            let s = unsafe { std::str::from_utf8_unchecked(&self.bytes[start..start + idx]) };
            return Some(std::borrow::Cow::Borrowed(s));
        }
        if rest[idx] != b'\\' {
            return None;
        }
        self.read_escaped_str_slow(quote_start, idx)
            .map(std::borrow::Cow::Owned)
    }

    #[inline]
    fn read_plain_str(&mut self) -> Option<&'a str> {
        self.skip_ws();
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let rest = &self.bytes[start..];
        let idx = if rest.len() >= 8 {
            crate::model::find_first_json_escape(rest)?
        } else {
            let mut found = None;
            for (i, &b) in rest.iter().enumerate() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    found = Some(i);
                    break;
                }
            }
            found?
        };
        if rest[idx] != b'"' {
            return None;
        }
        self.pos = start + idx + 1;
        // SAFETY: `self.bytes` originates from a valid `&str`, and both boundaries are ASCII `"`.
        Some(unsafe { std::str::from_utf8_unchecked(&self.bytes[start..start + idx]) })
    }

    #[inline]
    fn read_bool(&mut self) -> Option<bool> {
        self.skip_ws();
        let rest = &self.bytes[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Some(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Some(false)
        } else {
            None
        }
    }

    #[inline]
    fn read_null(&mut self) -> Option<()> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Some(())
        } else {
            None
        }
    }

    #[inline]
    fn read_u32_simple(&mut self) -> Option<u32> {
        self.skip_ws();
        let start = self.pos;
        let first = *self.bytes.get(start)?;
        if !first.is_ascii_digit() {
            return None;
        }
        if first == b'0' {
            self.pos += 1;
            if self
                .bytes
                .get(self.pos)
                .is_some_and(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E'))
            {
                return None;
            }
            return Some(0);
        }
        let mut val: u64 = 0;
        while let Some(&c) = self.bytes.get(self.pos) {
            if c.is_ascii_digit() {
                val = val.checked_mul(10)?.checked_add((c - b'0') as u64)?;
                self.pos += 1;
            } else if matches!(c, b'.' | b'e' | b'E') {
                return None;
            } else {
                break;
            }
        }
        u32::try_from(val).ok()
    }

    #[inline]
    fn read_string_vec(&mut self) -> Option<Vec<String>> {
        self.expect_byte(b'[')?;
        let mut out = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Some(out);
        }
        loop {
            out.push(self.read_plain_str()?.to_owned());
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(out);
                }
                _ => return None,
            }
        }
    }

    #[inline]
    fn read_string_btree_with_raw<const CAPTURE_RAW: bool>(
        &mut self,
    ) -> Option<(BTreeMap<String, String>, Option<serde_json::Value>)> {
        self.expect_byte(b'{')?;
        let mut pkg_map = BTreeMap::new();
        let mut raw_map = if CAPTURE_RAW {
            Some(serde_json::Map::with_capacity(4))
        } else {
            None
        };
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some((pkg_map, raw_map.map(serde_json::Value::Object)));
        }
        loop {
            let k = self.read_plain_str()?;
            self.expect_byte(b':')?;
            let v = self.read_plain_str()?;
            if let Some(ref mut rm) = raw_map {
                rm.insert(k.to_owned(), serde_json::Value::String(v.to_owned()));
            }
            pkg_map.insert(k.to_owned(), v.to_owned());
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some((pkg_map, raw_map.map(serde_json::Value::Object)));
                }
                _ => return None,
            }
        }
    }

    fn read_serde_value(&mut self, depth: u8) -> Option<serde_json::Value> {
        if depth > 24 {
            return None;
        }
        let b = self.peek()?;
        match b {
            b'"' => self
                .read_str_cow()
                .map(|s| serde_json::Value::String(s.into_owned())),
            b't' | b'f' => self.read_bool().map(serde_json::Value::Bool),
            b'n' => {
                self.read_null()?;
                Some(serde_json::Value::Null)
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Some(serde_json::Value::Array(arr));
                }
                loop {
                    arr.push(self.read_serde_value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(serde_json::Value::Array(arr));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                let mut map = serde_json::Map::with_capacity(4);
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Some(serde_json::Value::Object(map));
                }
                loop {
                    let k = self.read_str_cow()?.into_owned();
                    self.expect_byte(b':')?;
                    let v = self.read_serde_value(depth + 1)?;
                    map.insert(k, v);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(serde_json::Value::Object(map));
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if b == b'-' {
                    self.pos += 1;
                }
                let first = *self.bytes.get(self.pos)?;
                if !first.is_ascii_digit() {
                    return None;
                }
                if first == b'0' {
                    self.pos += 1;
                    if self.bytes.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    if b == b'-'
                        && !self
                            .bytes
                            .get(self.pos)
                            .is_some_and(|&c| matches!(c, b'.' | b'e' | b'E'))
                    {
                        return serde_json::from_slice(&self.bytes[start..self.pos]).ok();
                    }
                } else {
                    while self.bytes.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                        self.pos += 1;
                    }
                }
                if self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|&c| matches!(c, b'.' | b'e' | b'E'))
                {
                    while self.bytes.get(self.pos).is_some_and(|&c| {
                        c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')
                    }) {
                        self.pos += 1;
                    }
                    return serde_json::from_slice(&self.bytes[start..self.pos]).ok();
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                if b == b'-' {
                    let v: i64 = s.parse().ok()?;
                    Some(serde_json::Value::Number(serde_json::Number::from(v)))
                } else {
                    let v: u64 = s.parse().ok()?;
                    Some(serde_json::Value::Number(serde_json::Number::from(v)))
                }
            }
            _ => None,
        }
    }

    #[inline]
    fn skip_json_string(&mut self) -> Option<()> {
        self.skip_ws();
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        let quote_start = self.pos;
        let start = quote_start + 1;
        let rest = &self.bytes[start..];
        let idx = if rest.len() >= 8 {
            crate::model::find_first_json_escape(rest)?
        } else {
            let mut found = None;
            for (i, &b) in rest.iter().enumerate() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    found = Some(i);
                    break;
                }
            }
            found?
        };
        if rest[idx] == b'"' {
            self.pos = start + idx + 1;
            return Some(());
        }
        if rest[idx] != b'\\' {
            return None;
        }
        let _ = self.read_escaped_str_slow(quote_start, idx)?;
        Some(())
    }

    fn skip_plain_value(&mut self, depth: u8) -> Option<()> {
        if depth > 24 {
            return None;
        }
        match self.peek()? {
            b'"' => self.skip_json_string(),
            b't' | b'f' => {
                self.read_bool()?;
                Some(())
            }
            b'n' => self.read_null(),
            b'[' => {
                self.pos += 1;
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_plain_value(depth + 1)?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_json_string()?;
                    self.expect_byte(b':')?;
                    self.skip_plain_value(depth + 1)?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                let b = self.bytes[self.pos];
                if b == b'-' {
                    self.pos += 1;
                }
                let first = *self.bytes.get(self.pos)?;
                if !first.is_ascii_digit() {
                    return None;
                }
                if first == b'0' {
                    self.pos += 1;
                    if self.bytes.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    if b == b'-'
                        && !self
                            .bytes
                            .get(self.pos)
                            .is_some_and(|&c| matches!(c, b'.' | b'e' | b'E'))
                    {
                        serde_json::from_slice::<serde_json::Value>(&self.bytes[start..self.pos])
                            .ok()?;
                        return Some(());
                    }
                } else {
                    while self.bytes.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                        self.pos += 1;
                    }
                }
                if self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|&c| matches!(c, b'.' | b'e' | b'E'))
                {
                    while self.bytes.get(self.pos).is_some_and(|&c| {
                        c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')
                    }) {
                        self.pos += 1;
                    }
                    serde_json::from_slice::<serde_json::Value>(&self.bytes[start..self.pos])
                        .ok()?;
                }
                Some(())
            }
            _ => None,
        }
    }

    fn read_package<const CAPTURE_RAW: bool>(&mut self) -> Option<LockfilePackage> {
        self.expect_byte(b'{')?;
        let mut pkg = LockfilePackage::default();
        let mut raw_map = if CAPTURE_RAW {
            Some(serde_json::Map::with_capacity(8))
        } else {
            None
        };
        let mut seen: u32 = 0;
        let mut needs_normalize = false;

        if self.peek()? == b'}' {
            self.pos += 1;
            if let Some(rm) = raw_map {
                pkg.raw_value = Some(serde_json::Value::Object(rm));
            }
            return Some(pkg);
        }

        loop {
            let ks = self.read_plain_str()?;
            self.expect_byte(b':')?;

            macro_rules! fast_str_opt {
                ($field:ident, $bit:expr) => {{
                    if (seen & (1 << $bit)) != 0 {
                        return None;
                    }
                    seen |= 1 << $bit;
                    let v = match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            None
                        }
                        _ => Some(self.read_plain_str()?.to_owned()),
                    };
                    if let Some(ref mut rm) = raw_map {
                        let rv = match &v {
                            Some(s) => serde_json::Value::String(s.clone()),
                            None => serde_json::Value::Null,
                        };
                        rm.insert(ks.to_owned(), rv);
                    }
                    pkg.$field = v;
                }};
            }

            macro_rules! fast_bool_opt {
                ($field:ident, $bit:expr) => {{
                    if (seen & (1 << $bit)) != 0 {
                        return None;
                    }
                    seen |= 1 << $bit;
                    let v = match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            None
                        }
                        _ => Some(self.read_bool()?),
                    };
                    if v == Some(false) {
                        needs_normalize = true;
                    }
                    if let Some(ref mut rm) = raw_map {
                        let rv = match v {
                            Some(b) => serde_json::Value::Bool(b),
                            None => serde_json::Value::Null,
                        };
                        rm.insert(ks.to_owned(), rv);
                    }
                    pkg.$field = v;
                }};
            }

            macro_rules! fast_map_opt {
                ($field:ident, $bit:expr) => {{
                    if (seen & (1 << $bit)) != 0 {
                        return None;
                    }
                    seen |= 1 << $bit;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.$field = None;
                        }
                        _ => {
                            let (m, rv) = self.read_string_btree_with_raw::<CAPTURE_RAW>()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), rv?);
                            }
                            pkg.$field = Some(m);
                        }
                    }
                }};
            }

            macro_rules! fast_platform {
                ($field:ident, $bit:expr) => {{
                    if (seen & (1 << $bit)) != 0 {
                        return None;
                    }
                    seen |= 1 << $bit;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.$field = None;
                        }
                        b'"' => {
                            let s = self.read_plain_str()?.to_owned();
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::String(s.clone()));
                            }
                            pkg.$field = Some(PlatformList::from(s));
                        }
                        b'[' => {
                            let list = self.read_string_vec()?;
                            if list.is_empty() {
                                needs_normalize = true;
                            }
                            if let Some(ref mut rm) = raw_map {
                                let arr = list
                                    .iter()
                                    .map(|s| serde_json::Value::String(s.clone()))
                                    .collect();
                                rm.insert(ks.to_owned(), serde_json::Value::Array(arr));
                            }
                            pkg.$field = Some(PlatformList::from(list));
                        }
                        _ => return None,
                    }
                }};
            }

            match ks {
                "name" => fast_str_opt!(name, 0),
                "version" => fast_str_opt!(version, 1),
                "resolved" => fast_str_opt!(resolved, 2),
                "integrity" | "_integrity" => fast_str_opt!(integrity, 3),
                "link" => fast_bool_opt!(link, 4),
                "dev" => fast_bool_opt!(dev, 5),
                "optional" => fast_bool_opt!(optional, 6),
                "devOptional" => {
                    fast_bool_opt!(dev_optional, 7);
                    if pkg.dev_optional == Some(true) {
                        needs_normalize = true;
                    }
                }
                "peer" => fast_bool_opt!(peer, 8),
                "peerOptional" => fast_bool_opt!(peer_optional, 9),
                "inBundle" | "bundled" => fast_bool_opt!(in_bundle, 10),
                "hasInstallScript" => fast_bool_opt!(has_install_script, 11),
                "hasShrinkwrap" | "_hasShrinkwrap" => fast_bool_opt!(has_shrinkwrap, 12),
                "extraneous" => fast_bool_opt!(extraneous, 13),
                "license" => {
                    if (seen & (1 << 14)) != 0 {
                        return None;
                    }
                    seen |= 1 << 14;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.license = None;
                        }
                        b'"' => {
                            let s = self.read_plain_str()?.to_owned();
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::String(s.clone()));
                            }
                            pkg.license = if s.is_empty() { None } else { Some(s) };
                        }
                        _ => {
                            let val = self.read_serde_value(0)?;
                            let parsed = crate::model::license_from_value(&val);
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), val);
                            }
                            pkg.license = parsed;
                        }
                    }
                }
                "os" => fast_platform!(os, 15),
                "cpu" => fast_platform!(cpu, 16),
                "libc" => fast_platform!(libc, 17),
                "dependencies" => fast_map_opt!(dependencies, 18),
                "bin" => {
                    if (seen & (1 << 19)) != 0 {
                        return None;
                    }
                    seen |= 1 << 19;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.bin = None;
                        }
                        b'"' => {
                            let s = self.read_plain_str()?.to_owned();
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::String(s.clone()));
                            }
                            pkg.bin = Some(PackageBin::Single(s));
                        }
                        b'{' => {
                            let (m, rv) = self.read_string_btree_with_raw::<CAPTURE_RAW>()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), rv?);
                            }
                            pkg.bin = Some(PackageBin::Map(m));
                        }
                        _ => return None,
                    }
                }
                "devDependencies" => fast_map_opt!(dev_dependencies, 20),
                "engines" => {
                    if (seen & (1 << 21)) != 0 {
                        return None;
                    }
                    seen |= 1 << 21;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.engines = None;
                        }
                        b'"' => {
                            let s = self.read_plain_str()?.to_owned();
                            if s.is_empty() {
                                needs_normalize = true;
                            }
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::String(s.clone()));
                            }
                            pkg.engines = Some(PackageEngines::String(s));
                        }
                        b'{' => {
                            let (m, rv) = self.read_string_btree_with_raw::<CAPTURE_RAW>()?;
                            if m.is_empty() {
                                needs_normalize = true;
                            }
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), rv?);
                            }
                            pkg.engines = Some(PackageEngines::Map(m));
                        }
                        _ => return None,
                    }
                }
                "optionalDependencies" => fast_map_opt!(optional_dependencies, 22),
                "peerDependencies" => fast_map_opt!(peer_dependencies, 23),
                "peerDependenciesMeta" => {
                    if (seen & (1 << 24)) != 0 {
                        return None;
                    }
                    seen |= 1 << 24;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.peer_dependencies_meta = None;
                        }
                        b'{' => {
                            let val = self.read_serde_value(0)?;
                            let parsed = match &val {
                                serde_json::Value::Object(m) => {
                                    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                                }
                                _ => return None,
                            };
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), val);
                            }
                            pkg.peer_dependencies_meta = Some(parsed);
                        }
                        _ => return None,
                    }
                }
                "bundleDependencies" | "bundledDependencies" => {
                    if (seen & (1 << 25)) != 0 {
                        return None;
                    }
                    seen |= 1 << 25;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.bundle_dependencies = None;
                        }
                        b't' | b'f' => {
                            let b = self.read_bool()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Bool(b));
                            }
                            pkg.bundle_dependencies = Some(BundledDependencies::Boolean(b));
                        }
                        b'[' => {
                            let list = self.read_string_vec()?;
                            if let Some(ref mut rm) = raw_map {
                                let arr = list
                                    .iter()
                                    .map(|s| serde_json::Value::String(s.clone()))
                                    .collect();
                                rm.insert(ks.to_owned(), serde_json::Value::Array(arr));
                            }
                            pkg.bundle_dependencies = Some(BundledDependencies::List(list));
                        }
                        _ => return None,
                    }
                }
                "workspaces" => {
                    if (seen & (1 << 26)) != 0 {
                        return None;
                    }
                    seen |= 1 << 26;
                    match self.peek()? {
                        b'n' => {
                            self.read_null()?;
                            if let Some(ref mut rm) = raw_map {
                                rm.insert(ks.to_owned(), serde_json::Value::Null);
                            }
                            pkg.workspaces = None;
                        }
                        b'[' => {
                            let list = self.read_string_vec()?;
                            if let Some(ref mut rm) = raw_map {
                                let arr = list
                                    .iter()
                                    .map(|s| serde_json::Value::String(s.clone()))
                                    .collect();
                                rm.insert(ks.to_owned(), serde_json::Value::Array(arr));
                            }
                            pkg.workspaces = Some(list);
                        }
                        _ => return None,
                    }
                }
                _ => {
                    let val = self.read_serde_value(0)?;
                    let is_dir = ks == "directories";
                    let is_falsy_deprecated = ks == "deprecated"
                        && (val == serde_json::Value::Bool(false) || val.is_null() || val == "");
                    if is_dir || is_falsy_deprecated {
                        if is_falsy_deprecated {
                            pkg.extra.remove("deprecated");
                        }
                        if let Some(ref mut rm) = raw_map {
                            rm.insert(ks.to_owned(), val);
                        }
                    } else {
                        if let Some(ref mut rm) = raw_map {
                            rm.insert(ks.to_owned(), val.clone());
                        }
                        pkg.extra.insert(ks.to_owned(), val);
                    }
                }
            }

            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    if needs_normalize {
                        pkg.normalize_flags_keeping_raw();
                    }
                    if let Some(rm) = raw_map {
                        pkg.raw_value = Some(serde_json::Value::Object(rm));
                    }
                    return Some(pkg);
                }
                _ => return None,
            }
        }
    }
    fn enrich_v2_deps_map(
        &mut self,
        path_buf: &mut String,
        packages: &mut BTreeMap<String, LockfilePackage>,
    ) -> Option<()> {
        self.expect_byte(b'{')?;
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(());
        }
        loop {
            let dep_name = self.read_plain_str()?;
            self.expect_byte(b':')?;
            self.expect_byte(b'{')?;

            let prev_len = path_buf.len();
            if prev_len == 0 {
                path_buf.push_str("node_modules/");
            } else {
                path_buf.push_str("/node_modules/");
            }
            path_buf.push_str(dep_name);

            let mut explicit_name: Option<&str> = None;
            let mut dep_version: &str = "";
            let mut dev = false;
            let mut optional = false;
            let mut dev_optional = false;
            let mut peer = false;
            let mut peer_optional = false;
            let mut bundled = false;
            let mut has_install_script = false;
            let mut has_shrinkwrap = false;

            if self.peek()? != b'}' {
                loop {
                    let fk = self.read_plain_str()?;
                    self.expect_byte(b':')?;
                    match fk {
                        "version" => {
                            dep_version = self.read_plain_str()?;
                            if dep_version.starts_with("file:")
                                && !dep_version.ends_with(".tgz")
                                && !dep_version.ends_with(".tar.gz")
                                && !dep_version.ends_with(".tar")
                            {
                                path_buf.truncate(prev_len);
                                return None;
                            }
                        }
                        "name" => explicit_name = Some(self.read_plain_str()?),
                        "dev" => dev = self.read_bool()?,
                        "optional" => optional = self.read_bool()?,
                        "devOptional" => dev_optional = self.read_bool()?,
                        "peer" => peer = self.read_bool()?,
                        "peerOptional" => peer_optional = self.read_bool()?,
                        "bundled" | "inBundle" => bundled = self.read_bool()?,
                        "hasInstallScript" => has_install_script = self.read_bool()?,
                        "hasShrinkwrap" => has_shrinkwrap = self.read_bool()?,
                        "dependencies" => {
                            self.enrich_v2_deps_map(path_buf, packages)?;
                        }
                        _ => self.skip_plain_value(0)?,
                    }
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => break,
                        _ => {
                            path_buf.truncate(prev_len);
                            return None;
                        }
                    }
                }
            }
            self.pos += 1;

            let Some(pkg) = packages.get_mut(path_buf.as_str()) else {
                path_buf.truncate(prev_len);
                return None;
            };
            if pkg.name.is_none() {
                if let Some(alias_part) = dep_version.strip_prefix("npm:") {
                    let name = match alias_part.rfind('@') {
                        Some(at_idx) if at_idx > 0 => &alias_part[..at_idx],
                        _ => alias_part,
                    };
                    if name != dep_name {
                        pkg.name = Some(name.to_owned());
                    }
                } else if let Some(n) = explicit_name {
                    if n != dep_name {
                        pkg.name = Some(n.to_owned());
                    }
                }
            }
            if pkg.dev.is_none() && dev {
                pkg.dev = Some(true);
            }
            if pkg.optional.is_none() && optional {
                pkg.optional = Some(true);
            }
            if pkg.dev_optional.is_none() && dev_optional {
                pkg.dev_optional = Some(true);
            }
            if pkg.peer.is_none() && peer {
                pkg.peer = Some(true);
            }
            if pkg.peer_optional.is_none() && peer_optional {
                pkg.peer_optional = Some(true);
            }
            if pkg.in_bundle.is_none() && bundled {
                pkg.in_bundle = Some(true);
            }
            if pkg.has_install_script.is_none() && has_install_script {
                pkg.has_install_script = Some(true);
            }
            if pkg.has_shrinkwrap.is_none() && has_shrinkwrap {
                pkg.has_shrinkwrap = Some(true);
            }
            if pkg.dev_optional == Some(true) {
                pkg.dev = None;
                pkg.optional = None;
            }
            pkg.raw_value = None;
            path_buf.truncate(prev_len);

            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

#[inline]
fn insert_normalized_pkg(
    pkgs: &mut BTreeMap<String, LockfilePackage>,
    pkg_key: &str,
    pkg: LockfilePackage,
) {
    if pkg_key.as_bytes().contains(&b'\\') {
        pkgs.insert(rnpm_core::to_posix_path(pkg_key), pkg);
    } else {
        pkgs.insert(pkg_key.to_owned(), pkg);
    }
}

fn parse_packages_chunk<const CAPTURE_RAW: bool>(
    bytes: &[u8],
    start: usize,
    end: usize,
) -> Option<Vec<(String, LockfilePackage)>> {
    let mut sub = FastLockfileScanner {
        bytes: &bytes[..end],
        pos: start,
    };
    let mut out = Vec::with_capacity(((end - start) / 220).max(16));
    loop {
        let pkg_key = sub.read_plain_str()?;
        sub.expect_byte(b':')?;
        let pkg = sub.read_package::<CAPTURE_RAW>()?;
        let norm_key = if pkg_key.as_bytes().contains(&b'\\') {
            rnpm_core::to_posix_path(pkg_key)
        } else {
            pkg_key.to_owned()
        };
        out.push((norm_key, pkg));
        match sub.peek() {
            Some(b',') => sub.pos += 1,
            None => return Some(out),
            _ => return None,
        }
    }
}

fn try_parse_packages_parallel(
    r: &mut FastLockfileScanner<'_>,
    capture_raw: bool,
) -> Option<BTreeMap<String, LockfilePackage>> {
    let entries_start = r.pos;
    let bytes = r.bytes;
    let len = bytes.len();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(4);
    let target_chunk = ((len - entries_start) / workers).max(24 * 1024);

    let mut p = entries_start;
    let mut depth = 0usize;
    let mut last_cut = entries_start;
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(workers + 1);
    let mut found_close = false;

    while p < len {
        match bytes[p] {
            b'"' => {
                p += 1;
                loop {
                    let rest = &bytes[p..];
                    let idx = if rest.len() >= 8 {
                        crate::model::find_first_json_escape(rest)?
                    } else {
                        rest.iter()
                            .position(|&c| c == b'"' || c == b'\\' || c < 0x20)?
                    };
                    if rest[idx] == b'"' {
                        p += idx + 1;
                        break;
                    }
                    if rest[idx] == b'\\' {
                        p += idx + 2;
                        if p > len {
                            return None;
                        }
                    } else {
                        return None;
                    }
                }
            }
            b'{' => {
                depth += 1;
                p += 1;
            }
            b'}' => {
                if depth == 0 {
                    ranges.push((last_cut, p));
                    r.pos = p;
                    found_close = true;
                    break;
                }
                depth -= 1;
                p += 1;
            }
            b',' if depth == 0 => {
                if p - last_cut >= target_chunk && ranges.len() + 1 < workers {
                    ranges.push((last_cut, p));
                    last_cut = p + 1;
                }
                p += 1;
            }
            _ => p += 1,
        }
    }

    if !found_close {
        return None;
    }

    let chunk_vecs: Vec<Option<Vec<(String, LockfilePackage)>>> = std::thread::scope(|s| {
        if ranges.len() <= 1 {
            return ranges
                .iter()
                .map(|&(start, end)| {
                    if capture_raw {
                        parse_packages_chunk::<true>(bytes, start, end)
                    } else {
                        parse_packages_chunk::<false>(bytes, start, end)
                    }
                })
                .collect();
        }
        let handles: Vec<_> = ranges[1..]
            .iter()
            .map(|&(start, end)| {
                s.spawn(move || {
                    if capture_raw {
                        parse_packages_chunk::<true>(bytes, start, end)
                    } else {
                        parse_packages_chunk::<false>(bytes, start, end)
                    }
                })
            })
            .collect();
        let first = {
            let (start, end) = ranges[0];
            if capture_raw {
                parse_packages_chunk::<true>(bytes, start, end)
            } else {
                parse_packages_chunk::<false>(bytes, start, end)
            }
        };
        let mut results = Vec::with_capacity(ranges.len());
        results.push(first);
        for h in handles {
            results.push(h.join().ok().flatten());
        }
        results
    });

    let mut pkgs = BTreeMap::new();
    for opt_vec in chunk_vecs {
        let vec = opt_vec?;
        for (k, v) in vec {
            pkgs.insert(k, v);
        }
    }
    Some(pkgs)
}

pub(crate) fn try_parse_lockfile_v3_fast(content: &str, capture_raw: bool) -> Option<LockfileV3> {
    try_parse_lockfile_fast_impl(content, capture_raw, false)
}

pub(crate) fn try_parse_and_migrate_fast(content: &str) -> Option<LockfileV3> {
    try_parse_lockfile_fast_impl(content, true, true)
}

pub(crate) fn try_parse_and_migrate_readonly_fast(content: &str) -> Option<LockfileV3> {
    try_parse_lockfile_fast_impl(content, false, true)
}

fn try_parse_lockfile_fast_impl(
    content: &str,
    capture_raw: bool,
    migrate_v2: bool,
) -> Option<LockfileV3> {
    let mut r = FastLockfileScanner {
        bytes: content.as_bytes(),
        pos: 0,
    };
    r.expect_byte(b'{')?;
    let mut name: Option<String> = None;
    let mut version: Option<Option<String>> = None;
    let mut lockfile_version: Option<u32> = None;
    let mut requires: Option<Option<bool>> = None;
    let mut packages: Option<BTreeMap<String, LockfilePackage>> = None;
    let mut deps_start: Option<usize> = None;
    let mut seen_deps = false;
    let mut v2_enriched = false;

    if r.peek()? == b'}' {
        r.pos += 1;
        r.skip_ws();
        if r.pos != r.bytes.len() {
            return None;
        }
        if migrate_v2 {
            return None;
        }
        return Some(LockfileV3 {
            name: String::new(),
            version: None,
            lockfile_version: crate::migration::default_lockfile_version(),
            requires: None,
            packages: BTreeMap::new(),
        });
    }

    loop {
        let key = r.read_plain_str()?;
        r.expect_byte(b':')?;
        match key {
            "name" => {
                if name.is_some() {
                    return None;
                }
                name = Some(r.read_plain_str()?.to_owned());
            }
            "version" => {
                if version.is_some() {
                    return None;
                }
                version = Some(match r.peek()? {
                    b'n' => {
                        r.read_null()?;
                        None
                    }
                    _ => Some(r.read_plain_str()?.to_owned()),
                });
            }
            "lockfileVersion" => {
                if lockfile_version.is_some() {
                    return None;
                }
                lockfile_version = Some(r.read_u32_simple()?);
            }
            "requires" => {
                if requires.is_some() {
                    return None;
                }
                requires = Some(match r.peek()? {
                    b'n' => {
                        r.read_null()?;
                        None
                    }
                    _ => Some(r.read_bool()?),
                });
            }
            "packages" => {
                if packages.is_some() {
                    return None;
                }
                r.expect_byte(b'{')?;
                let pkgs = if r.peek()? == b'}' {
                    BTreeMap::new()
                } else if capture_raw && r.bytes.len().saturating_sub(r.pos) >= 256 * 1024 {
                    try_parse_packages_parallel(&mut r, capture_raw)?
                } else {
                    let mut pkgs = BTreeMap::new();
                    if capture_raw {
                        loop {
                            let pkg_key = r.read_plain_str()?;
                            r.expect_byte(b':')?;
                            let pkg = r.read_package::<true>()?;
                            insert_normalized_pkg(&mut pkgs, pkg_key, pkg);
                            match r.peek()? {
                                b',' => r.pos += 1,
                                b'}' => break,
                                _ => return None,
                            }
                        }
                    } else {
                        loop {
                            let pkg_key = r.read_plain_str()?;
                            r.expect_byte(b':')?;
                            let pkg = r.read_package::<false>()?;
                            insert_normalized_pkg(&mut pkgs, pkg_key, pkg);
                            match r.peek()? {
                                b',' => r.pos += 1,
                                b'}' => break,
                                _ => return None,
                            }
                        }
                    }
                    pkgs
                };
                r.pos += 1;
                packages = Some(pkgs);
            }
            "dependencies" => {
                if seen_deps {
                    return None;
                }
                seen_deps = true;
                let mut enriched_now = false;
                if migrate_v2 && lockfile_version == Some(2) {
                    if let Some(ref mut pkgs) = packages {
                        if !pkgs.is_empty()
                            && pkgs.get("").is_some_and(|root| root.dependencies.is_some())
                        {
                            let mut path_buf = String::with_capacity(64);
                            r.enrich_v2_deps_map(&mut path_buf, pkgs)?;
                            v2_enriched = true;
                            enriched_now = true;
                        }
                    }
                }
                if !enriched_now {
                    r.skip_ws();
                    deps_start = Some(r.pos);
                    r.skip_plain_value(0)?;
                }
            }
            _ => r.skip_plain_value(0)?,
        }

        match r.peek()? {
            b',' => r.pos += 1,
            b'}' => {
                r.pos += 1;
                r.skip_ws();
                if r.pos != r.bytes.len() {
                    return None;
                }
                let eff_ver = lockfile_version
                    .unwrap_or_else(crate::migration::default_lockfile_version);
                if migrate_v2 {
                    if eff_ver == 3 {
                        let pkgs = packages?;
                        if pkgs.is_empty() {
                            return None;
                        }
                        return Some(LockfileV3 {
                            name: name.unwrap_or_default(),
                            version: version.unwrap_or(None),
                            lockfile_version: 3,
                            requires: requires.unwrap_or(None),
                            packages: pkgs,
                        });
                    }
                    if eff_ver == 2 {
                        let mut pkgs = packages?;
                        if pkgs.is_empty()
                            || !pkgs.get("").is_some_and(|root| root.dependencies.is_some())
                        {
                            return None;
                        }
                        if !v2_enriched {
                            if let Some(ds) = deps_start {
                                let mut deps_scanner = FastLockfileScanner {
                                    bytes: content.as_bytes(),
                                    pos: ds,
                                };
                                let mut path_buf = String::with_capacity(64);
                                deps_scanner.enrich_v2_deps_map(&mut path_buf, &mut pkgs)?;
                            }
                        }
                        if capture_raw {
                            for v in pkgs.values_mut() {
                                v.normalize_flags();
                            }
                        } else if let Some(root) = pkgs.get_mut("") {
                            root.normalize_flags();
                        }
                        return Some(LockfileV3 {
                            name: name.unwrap_or_default(),
                            version: version.unwrap_or(None),
                            lockfile_version: 3,
                            requires: requires.unwrap_or(None).or(Some(true)),
                            packages: pkgs,
                        });
                    }
                    return None;
                }
                return Some(LockfileV3 {
                    name: name.unwrap_or_default(),
                    version: version.unwrap_or(None),
                    lockfile_version: eff_ver,
                    requires: requires.unwrap_or(None),
                    packages: packages.unwrap_or_default(),
                });
            }
            _ => return None,
        }
    }
}
