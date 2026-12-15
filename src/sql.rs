//! PostgreSQL behind the small rusqlite-shaped API the queries were written for.
//!
//! The queries keep their shape (`execute`, `query_row`, `prepare` + `query_map`,
//! `?N` placeholders, `params![…]`) and SQLite's loose typing: a value is bound to
//! whatever type PostgreSQL inferred for its placeholder (an integer to `INT4`,
//! `INT8`, `NUMERIC`, `TEXT`…), and a column is read back into the Rust type asked
//! for, like rusqlite does. What differs in SQL itself (`RETURNING`,
//! `string_agg`, `->>`) is written in PostgreSQL in the queries.
//!
//! The client sits in a `RefCell` so every method takes `&self`, as rusqlite's
//! do: a pooled connection is used by one thread at a time, and rows are read
//! in full before the caller's closure runs, so no borrow outlives a call.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;

use bytes::{BufMut, BytesMut};
use postgres::types::{FromSql, IsNull, ToSql as PgToSql, Type, to_sql_checked};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum Error {
    /// `query_row` found no row (`.optional()` turns it into `None`).
    QueryReturnedNoRows,
    Postgres(postgres::Error),
    /// A column could not be read as the type asked for.
    InvalidColumnType {
        index: usize,
        name: String,
        message: String,
    },
    /// A value could not be sent as the type of its placeholder.
    InvalidParameter(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::QueryReturnedNoRows => f.write_str("aucune ligne"),
            Error::Postgres(e) => match e.as_db_error() {
                Some(db) => write!(f, "{} ({})", db.message(), db.code().code()),
                None => write!(f, "{e}"),
            },
            Error::InvalidColumnType { index, name, message } => write!(f, "colonne {index} ({name}) : {message}"),
            Error::InvalidParameter(message) => write!(f, "paramètre : {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Postgres(e) => Some(e),
            _ => None,
        }
    }
}

impl From<postgres::Error> for Error {
    fn from(e: postgres::Error) -> Self {
        Error::Postgres(e)
    }
}

impl Error {
    /// SQLSTATE of a server error (`23505` unique violation, …).
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Postgres(e) => e.code().map(|c| c.code()),
            _ => None,
        }
    }
}

pub trait OptionalExtension<T> {
    fn optional(self) -> Result<Option<T>>;
}

impl<T> OptionalExtension<T> for Result<T> {
    fn optional(self) -> Result<Option<T>> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

// ── Values ───────────────────────────────────────────────────────────────

/// A value as SQLite knows them; converted to and from PostgreSQL's types.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

type BoxError = Box<dyn std::error::Error + Sync + Send>;

fn is_text(ty: &Type) -> bool {
    matches!(*ty, Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN)
}

impl PgToSql for Value {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, BoxError> {
        match self {
            Value::Null => return Ok(IsNull::Yes),
            Value::Integer(i) => match *ty {
                Type::INT8 => out.put_i64(*i),
                Type::INT4 => out.put_i32(i32::try_from(*i)?),
                Type::INT2 => out.put_i16(i16::try_from(*i)?),
                Type::FLOAT8 => out.put_f64(*i as f64),
                Type::FLOAT4 => out.put_f32(*i as f32),
                Type::BOOL => out.put_u8(u8::from(*i != 0)),
                Type::NUMERIC => encode_numeric(*i, out),
                ref t if is_text(t) => out.put_slice(i.to_string().as_bytes()),
                _ => return Err(format!("entier envoyé pour {ty}").into()),
            },
            Value::Real(r) => match *ty {
                Type::FLOAT8 => out.put_f64(*r),
                Type::FLOAT4 => out.put_f32(*r as f32),
                ref t if is_text(t) => out.put_slice(r.to_string().as_bytes()),
                _ => return Err(format!("réel envoyé pour {ty}").into()),
            },
            Value::Text(s) => match *ty {
                ref t if is_text(t) || *t == Type::JSON => out.put_slice(s.as_bytes()),
                Type::JSONB => {
                    out.put_u8(1);
                    out.put_slice(s.as_bytes());
                }
                Type::INT8 | Type::INT4 | Type::INT2 | Type::BOOL | Type::NUMERIC => {
                    let i: i64 = s.trim().parse().map_err(|_| format!("texte « {s} » envoyé pour {ty}"))?;
                    return Value::Integer(i).to_sql(ty, out);
                }
                Type::FLOAT8 | Type::FLOAT4 => {
                    let r: f64 = s.trim().parse().map_err(|_| format!("texte « {s} » envoyé pour {ty}"))?;
                    return Value::Real(r).to_sql(ty, out);
                }
                _ => return Err(format!("texte envoyé pour {ty}").into()),
            },
            Value::Blob(b) => match *ty {
                Type::BYTEA => out.put_slice(b),
                _ => return Err(format!("binaire envoyé pour {ty}").into()),
            },
        }
        Ok(IsNull::No)
    }

    fn accepts(_: &Type) -> bool {
        true
    }

    to_sql_checked!();
}

/// NUMERIC binary form of an integer: digits in base 10 000, weight, sign, scale 0.
fn encode_numeric(value: i64, out: &mut BytesMut) {
    let mut rest = value.unsigned_abs();
    let mut digits = Vec::new();
    while rest > 0 {
        digits.push((rest % 10_000) as i16);
        rest /= 10_000;
    }
    digits.reverse();
    out.put_i16(digits.len() as i16);
    out.put_i16(digits.len().saturating_sub(1) as i16);
    out.put_u16(if value < 0 { 0x4000 } else { 0 });
    out.put_u16(0);
    for d in digits {
        out.put_i16(d);
    }
}

/// NUMERIC binary form to an integer (scale 0, in range) or a real.
fn decode_numeric(raw: &[u8]) -> Result<Value, BoxError> {
    let word = |i: usize| -> Result<u16, BoxError> {
        raw.get(i * 2..i * 2 + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| "NUMERIC tronqué".into())
    };
    let ndigits = word(0)? as usize;
    let weight = word(1)? as i16 as i32;
    let sign = word(2)?;
    let scale = word(3)?;
    if sign == 0xC000 {
        return Ok(Value::Real(f64::NAN));
    }
    let negative = sign == 0x4000;
    let mut int: i128 = 0;
    let mut fits = scale == 0;
    let mut real = 0.0f64;
    for i in 0..ndigits {
        let d = word(4 + i)? as i128;
        let power = weight - i as i32;
        real += d as f64 * 10_000f64.powi(power);
        if power >= 0 && fits {
            match 10_000i128.checked_pow(power as u32).and_then(|p| d.checked_mul(p)).and_then(|v| int.checked_add(v)) {
                Some(v) => int = v,
                None => fits = false,
            }
        } else if d != 0 {
            fits = false;
        }
    }
    if negative {
        int = -int;
        real = -real;
    }
    Ok(match i64::try_from(int) {
        Ok(i) if fits => Value::Integer(i),
        _ => Value::Real(real),
    })
}

impl<'a> FromSql<'a> for Value {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, BoxError> {
        Ok(match *ty {
            Type::BOOL => Value::Integer(i64::from(bool::from_sql(ty, raw)?)),
            Type::INT2 => Value::Integer(i16::from_sql(ty, raw)?.into()),
            Type::INT4 => Value::Integer(i32::from_sql(ty, raw)?.into()),
            Type::INT8 => Value::Integer(i64::from_sql(ty, raw)?),
            Type::OID => Value::Integer(u32::from_sql(ty, raw)?.into()),
            Type::FLOAT4 => Value::Real(f32::from_sql(ty, raw)?.into()),
            Type::FLOAT8 => Value::Real(f64::from_sql(ty, raw)?),
            Type::NUMERIC => decode_numeric(raw)?,
            Type::JSONB => Value::Text(String::from_utf8(raw.get(1..).unwrap_or_default().to_vec())?),
            Type::BYTEA => Value::Blob(raw.to_vec()),
            ref t if is_text(t) || *t == Type::JSON => Value::Text(String::from_utf8(raw.to_vec())?),
            _ => return Err(format!("type {ty} non pris en charge").into()),
        })
    }

    fn from_sql_null(_: &Type) -> Result<Self, BoxError> {
        Ok(Value::Null)
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}

// ── Parameters ───────────────────────────────────────────────────────────

pub trait ToSql {
    fn to_value(&self) -> Value;
}

impl ToSql for Value {
    fn to_value(&self) -> Value {
        self.clone()
    }
}

macro_rules! int_to_sql {
    ($($t:ty),*) => {$(
        impl ToSql for $t {
            fn to_value(&self) -> Value {
                Value::Integer(*self as i64)
            }
        }
    )*};
}
int_to_sql!(i8, i16, i32, i64, isize, u8, u16, u32);

macro_rules! wide_to_sql {
    ($($t:ty),*) => {$(
        impl ToSql for $t {
            fn to_value(&self) -> Value {
                // Beyond i64 (never stored by Pathos): sent as text, refused by integer columns.
                i64::try_from(*self).map(Value::Integer).unwrap_or_else(|_| Value::Text(self.to_string()))
            }
        }
    )*};
}
wide_to_sql!(u64, usize);

impl ToSql for f64 {
    fn to_value(&self) -> Value {
        Value::Real(*self)
    }
}

impl ToSql for f32 {
    fn to_value(&self) -> Value {
        Value::Real((*self).into())
    }
}

impl ToSql for bool {
    fn to_value(&self) -> Value {
        Value::Integer(i64::from(*self))
    }
}

impl ToSql for str {
    fn to_value(&self) -> Value {
        Value::Text(self.to_owned())
    }
}

impl ToSql for String {
    fn to_value(&self) -> Value {
        Value::Text(self.clone())
    }
}

impl ToSql for [u8] {
    fn to_value(&self) -> Value {
        Value::Blob(self.to_vec())
    }
}

impl ToSql for Vec<u8> {
    fn to_value(&self) -> Value {
        Value::Blob(self.clone())
    }
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_value(&self) -> Value {
        self.as_ref().map(ToSql::to_value).unwrap_or(Value::Null)
    }
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_value(&self) -> Value {
        (**self).to_value()
    }
}

impl<T: ToSql + ?Sized> ToSql for Box<T> {
    fn to_value(&self) -> Value {
        (**self).to_value()
    }
}

/// What a query accepts as parameters: `params![…]`, `[a, b]`, `[]`, tuples.
pub trait Params {
    fn into_values(self) -> Vec<Value>;
}

// `[]`: rusqlite's trick, a concrete element type for the empty array.
impl Params for [&(dyn ToSql + Send + Sync); 0] {
    fn into_values(self) -> Vec<Value> {
        Vec::new()
    }
}

impl Params for &[&dyn ToSql] {
    fn into_values(self) -> Vec<Value> {
        self.iter().map(|p| p.to_value()).collect()
    }
}

impl Params for Vec<Value> {
    fn into_values(self) -> Vec<Value> {
        self
    }
}

impl Params for () {
    fn into_values(self) -> Vec<Value> {
        Vec::new()
    }
}

macro_rules! tuple_params {
    ($($t:ident $i:tt),+) => {
        impl<$($t: ToSql),+> Params for ($($t,)+) {
            fn into_values(self) -> Vec<Value> {
                vec![$(self.$i.to_value()),+]
            }
        }
    };
}
tuple_params!(A 0);
tuple_params!(A 0, B 1);
tuple_params!(A 0, B 1, C 2);
tuple_params!(A 0, B 1, C 2, D 3);
tuple_params!(A 0, B 1, C 2, D 3, E 4);
tuple_params!(A 0, B 1, C 2, D 3, E 4, F 5);

macro_rules! array_params {
    ($($n:literal)*) => {$(
        impl<T: ToSql> Params for [T; $n] {
            fn into_values(self) -> Vec<Value> {
                self.iter().map(ToSql::to_value).collect()
            }
        }
        impl<T: ToSql + ?Sized> Params for &[&T; $n] {
            fn into_values(self) -> Vec<Value> {
                self.iter().map(|p| p.to_value()).collect()
            }
        }
    )*};
}
array_params!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);

/// Parameters as a slice of `&dyn ToSql`, like rusqlite's.
#[macro_export]
macro_rules! params {
    () => {
        &[] as &[&dyn $crate::sql::ToSql]
    };
    ($($p:expr),+ $(,)?) => {
        &[$(&$p as &dyn $crate::sql::ToSql),+] as &[&dyn $crate::sql::ToSql]
    };
}

pub use crate::params;

// ── Columns ──────────────────────────────────────────────────────────────

pub trait FromSqlValue: Sized {
    fn from_value(value: Value) -> Result<Self, String>;
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "NULL",
        Value::Integer(_) => "entier",
        Value::Real(_) => "réel",
        Value::Text(_) => "texte",
        Value::Blob(_) => "binaire",
    }
}

macro_rules! int_from_sql {
    ($($t:ty),*) => {$(
        impl FromSqlValue for $t {
            fn from_value(value: Value) -> Result<Self, String> {
                match value {
                    Value::Integer(i) => <$t>::try_from(i).map_err(|_| format!("{i} hors limites")),
                    other => Err(format!("{} lu comme entier", kind(&other))),
                }
            }
        }
    )*};
}
int_from_sql!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

impl FromSqlValue for f64 {
    fn from_value(value: Value) -> Result<Self, String> {
        match value {
            Value::Real(r) => Ok(r),
            Value::Integer(i) => Ok(i as f64),
            other => Err(format!("{} lu comme réel", kind(&other))),
        }
    }
}

impl FromSqlValue for f32 {
    fn from_value(value: Value) -> Result<Self, String> {
        f64::from_value(value).map(|r| r as f32)
    }
}

impl FromSqlValue for bool {
    fn from_value(value: Value) -> Result<Self, String> {
        match value {
            Value::Integer(i) => Ok(i != 0),
            other => Err(format!("{} lu comme booléen", kind(&other))),
        }
    }
}

impl FromSqlValue for String {
    fn from_value(value: Value) -> Result<Self, String> {
        match value {
            Value::Text(s) => Ok(s),
            other => Err(format!("{} lu comme texte", kind(&other))),
        }
    }
}

impl FromSqlValue for Vec<u8> {
    fn from_value(value: Value) -> Result<Self, String> {
        match value {
            Value::Blob(b) => Ok(b),
            Value::Text(s) => Ok(s.into_bytes()),
            other => Err(format!("{} lu comme binaire", kind(&other))),
        }
    }
}

impl FromSqlValue for Value {
    fn from_value(value: Value) -> Result<Self, String> {
        Ok(value)
    }
}

impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_value(value: Value) -> Result<Self, String> {
        match value {
            Value::Null => Ok(None),
            other => T::from_value(other).map(Some),
        }
    }
}

/// Column by position or by name.
pub trait RowIndex {
    fn index(&self, row: &postgres::Row) -> Option<usize>;
}

impl RowIndex for usize {
    fn index(&self, row: &postgres::Row) -> Option<usize> {
        (*self < row.len()).then_some(*self)
    }
}

impl RowIndex for &str {
    fn index(&self, row: &postgres::Row) -> Option<usize> {
        row.columns().iter().position(|c| c.name() == *self)
    }
}

pub struct Row<'a> {
    row: &'a postgres::Row,
}

impl Row<'_> {
    pub fn get<I: RowIndex, T: FromSqlValue>(&self, idx: I) -> Result<T> {
        let index = idx.index(self.row).ok_or_else(|| Error::InvalidColumnType {
            index: usize::MAX,
            name: String::new(),
            message: "colonne absente".into(),
        })?;
        let name = || self.row.columns()[index].name().to_owned();
        let value: Value = self.row.try_get(index).map_err(|e| Error::InvalidColumnType {
            index,
            name: name(),
            message: e.to_string(),
        })?;
        T::from_value(value).map_err(|message| Error::InvalidColumnType { index, name: name(), message })
    }
}

// ── Connection ───────────────────────────────────────────────────────────

thread_local! {
    static OFF_RUNTIME: Cell<bool> = const { Cell::new(false) };
}

/// Marks the work of `db::run` (on the blocking pool), where the synchronous
/// client may run its own little runtime.
pub fn off_runtime<R>(f: impl FnOnce() -> R) -> R {
    let before = OFF_RUNTIME.replace(true);
    let out = f();
    OFF_RUNTIME.set(before);
    out
}

/// The synchronous client panics when called from an async task (startup,
/// tests): there, the call hops to a short-lived thread.
pub fn blocking<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    if OFF_RUNTIME.get() || tokio::runtime::Handle::try_current().is_err() {
        return f();
    }
    std::thread::scope(|s| s.spawn(f).join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
}

/// `?N` → `$N` and a bare `?` → the next `$N`, outside strings, quoted names and comments.
pub fn translate(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 8);
    let mut chars = sql.chars().peekable();
    let mut next = 0u32;
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                out.push(c);
                for d in chars.by_ref() {
                    out.push(d);
                    if d == c {
                        break;
                    }
                }
            }
            '-' if chars.peek() == Some(&'-') => {
                out.push(c);
                for d in chars.by_ref() {
                    out.push(d);
                    if d == '\n' {
                        break;
                    }
                }
            }
            '?' => {
                let mut digits = String::new();
                while let Some(d) = chars.peek().filter(|d| d.is_ascii_digit()) {
                    digits.push(*d);
                    chars.next();
                }
                out.push('$');
                if digits.is_empty() {
                    next += 1;
                    out.push_str(&next.to_string());
                } else {
                    next = next.max(digits.parse().unwrap_or(0));
                    out.push_str(&digits);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Kept for call sites written for SQLite; PostgreSQL's MVCC needs no lock mode.
#[derive(Clone, Copy, Debug)]
pub enum TransactionBehavior {
    Deferred,
    Immediate,
    Exclusive,
}

pub struct Connection {
    // Dropped by hand: closing the client blocks, which an async task cannot do.
    client: std::mem::ManuallyDrop<RefCell<postgres::Client>>,
    statements: RefCell<HashMap<String, postgres::Statement>>,
    depth: Cell<u32>,
    /// Statements sent, for the tests that hold a query budget (027 `GRAPH_QUERIES`).
    sent: Cell<u64>,
}

impl Connection {
    pub fn new(client: postgres::Client) -> Self {
        Self {
            client: std::mem::ManuallyDrop::new(RefCell::new(client)),
            statements: RefCell::default(),
            depth: Cell::new(0),
            sent: Cell::new(0),
        }
    }

    /// Statements sent on this connection so far.
    #[cfg(test)]
    pub fn queries(&self) -> u64 {
        self.sent.get()
    }

    pub fn is_closed(&self) -> bool {
        self.client.borrow().is_closed()
    }

    /// Prepared once per connection; typed from the values when PostgreSQL
    /// cannot infer a placeholder's type on its own (`?1 IS NULL`, `SELECT ?1`).
    fn statement(&self, sql: &str, values: &[Value]) -> Result<postgres::Statement> {
        if let Some(stmt) = self.statements.borrow().get(sql) {
            return Ok(stmt.clone());
        }
        let mut guard = self.client.borrow_mut();
        let client: &mut postgres::Client = &mut guard;
        let prepared = blocking(|| client.prepare(sql));
        let stmt = match prepared {
            Ok(stmt) => stmt,
            Err(e) if e.code().is_some_and(|c| matches!(c.code(), "42P18" | "42P08" | "42725")) => {
                let types: Vec<Type> = values
                    .iter()
                    .map(|v| match v {
                        Value::Integer(_) => Type::INT8,
                        Value::Real(_) => Type::FLOAT8,
                        Value::Blob(_) => Type::BYTEA,
                        Value::Text(_) | Value::Null => Type::TEXT,
                    })
                    .collect();
                blocking(|| client.prepare_typed(sql, &types))?
            }
            Err(e) => return Err(e.into()),
        };
        drop(guard);
        self.statements.borrow_mut().insert(sql.to_owned(), stmt.clone());
        Ok(stmt)
    }

    fn run_query(&self, sql: &str, values: Vec<Value>) -> Result<Vec<postgres::Row>> {
        self.sent.set(self.sent.get() + 1);
        let sql = translate(sql);
        let stmt = self.statement(&sql, &values)?;
        let refs: Vec<&(dyn PgToSql + Sync)> = values.iter().map(|v| v as &(dyn PgToSql + Sync)).collect();
        let mut guard = self.client.borrow_mut();
        let client: &mut postgres::Client = &mut guard;
        Ok(blocking(|| client.query(&stmt, &refs))?)
    }

    pub fn execute<P: Params>(&self, sql: &str, params: P) -> Result<usize> {
        self.sent.set(self.sent.get() + 1);
        let sql = translate(sql);
        let values = params.into_values();
        let stmt = self.statement(&sql, &values)?;
        let refs: Vec<&(dyn PgToSql + Sync)> = values.iter().map(|v| v as &(dyn PgToSql + Sync)).collect();
        let mut guard = self.client.borrow_mut();
        let client: &mut postgres::Client = &mut guard;
        Ok(blocking(|| client.execute(&stmt, &refs))? as usize)
    }

    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        self.sent.set(self.sent.get() + 1);
        let mut guard = self.client.borrow_mut();
        let client: &mut postgres::Client = &mut guard;
        Ok(blocking(|| client.batch_execute(sql))?)
    }

    pub fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> Result<T>,
    {
        let rows = self.run_query(sql, params.into_values())?;
        let row = rows.first().ok_or(Error::QueryReturnedNoRows)?;
        f(&Row { row })
    }

    pub fn prepare(&self, sql: &str) -> Result<Statement<'_>> {
        Ok(Statement { conn: self, sql: sql.to_owned() })
    }

    pub fn prepare_cached(&self, sql: &str) -> Result<Statement<'_>> {
        self.prepare(sql)
    }

    /// Identifier given by the last insert on this connection (`lastval()`).
    pub fn last_insert_rowid(&self) -> Result<i64> {
        self.query_row("SELECT lastval()", [], |r| r.get(0))
    }

    pub fn transaction(&self) -> Result<Transaction<'_>> {
        let depth = self.depth.get();
        self.execute_batch(&if depth == 0 { "BEGIN".to_owned() } else { format!("SAVEPOINT sp{depth}") })?;
        self.depth.set(depth + 1);
        Ok(Transaction { conn: self, depth, done: false })
    }

    pub fn transaction_with_behavior(&self, _behavior: TransactionBehavior) -> Result<Transaction<'_>> {
        self.transaction()
    }

    pub fn unchecked_transaction(&self) -> Result<Transaction<'_>> {
        self.transaction()
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: taken once, here, and never used again.
        let client = unsafe { std::mem::ManuallyDrop::take(&mut self.client) }.into_inner();
        blocking(move || drop(client));
    }
}

pub struct Transaction<'a> {
    conn: &'a Connection,
    depth: u32,
    done: bool,
}

impl Transaction<'_> {
    pub fn commit(mut self) -> Result<()> {
        self.finish(true)
    }

    pub fn rollback(mut self) -> Result<()> {
        self.finish(false)
    }

    fn finish(&mut self, commit: bool) -> Result<()> {
        self.done = true;
        self.conn.depth.set(self.depth);
        let sql = match (self.depth, commit) {
            (0, true) => "COMMIT".to_owned(),
            (0, false) => "ROLLBACK".to_owned(),
            (d, true) => format!("RELEASE SAVEPOINT sp{d}"),
            (d, false) => format!("ROLLBACK TO SAVEPOINT sp{d}; RELEASE SAVEPOINT sp{d}"),
        };
        self.conn.execute_batch(&sql)
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.finish(false);
        }
    }
}

impl std::ops::Deref for Transaction<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn
    }
}

pub struct Statement<'a> {
    conn: &'a Connection,
    sql: String,
}

impl Statement<'_> {
    /// Rows mapped by `f`, read in full first (as an iterator of results, like rusqlite's).
    pub fn query_map<T, P, F>(&mut self, params: P, mut f: F) -> Result<std::vec::IntoIter<Result<T>>>
    where
        P: Params,
        F: FnMut(&Row<'_>) -> Result<T>,
    {
        let rows = self.conn.run_query(&self.sql, params.into_values())?;
        Ok(rows.iter().map(|row| f(&Row { row })).collect::<Vec<_>>().into_iter())
    }

    pub fn query_row<T, P, F>(&mut self, params: P, f: F) -> Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> Result<T>,
    {
        self.conn.query_row(&self.sql, params, f)
    }

    pub fn execute<P: Params>(&mut self, params: P) -> Result<usize> {
        self.conn.execute(&self.sql, params)
    }

    pub fn exists<P: Params>(&mut self, params: P) -> Result<bool> {
        Ok(!self.conn.run_query(&self.sql, params.into_values())?.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_outside_strings() {
        assert_eq!(
            translate("SELECT ?1, '?2', \"a?\" -- ?3\n FROM t WHERE x = ?2"),
            "SELECT $1, '?2', \"a?\" -- ?3\n FROM t WHERE x = $2"
        );
        assert_eq!(translate("VALUES (?, ?, ?)"), "VALUES ($1, $2, $3)");
    }

    #[test]
    fn numeric_round_trip() {
        for v in [0i64, 1, -7, 9_999, 10_000, 123_456_789, i64::MAX, i64::MIN + 1] {
            let mut out = BytesMut::new();
            encode_numeric(v, &mut out);
            assert_eq!(decode_numeric(&out).unwrap(), Value::Integer(v), "{v}");
        }
        // 12.5: ndigits 2, weight 0, positive, scale 1, digits 12 5000.
        let raw = [0, 2, 0, 0, 0, 0, 0, 1, 0, 12, 0x13, 0x88];
        assert_eq!(decode_numeric(&raw).unwrap(), Value::Real(12.5));
    }

    #[test]
    fn values_read_like_sqlite() {
        assert_eq!(bool::from_value(Value::Integer(1)), Ok(true));
        assert_eq!(f64::from_value(Value::Integer(3)), Ok(3.0));
        assert_eq!(Option::<String>::from_value(Value::Null), Ok(None));
        assert!(String::from_value(Value::Integer(3)).is_err());
        assert!(u8::from_value(Value::Integer(300)).is_err());
    }
}
