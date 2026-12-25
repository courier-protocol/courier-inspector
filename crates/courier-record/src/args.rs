//! Options of the form `--name value` and `--switch`.

use courier_record::Error;
use std::str::FromStr;

/// Wrong arguments. The program ends with status 2.
#[derive(Debug)]
pub struct Usage(pub String);

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Usage {}

pub struct Args(Vec<String>);

impl Args {
    pub fn from_env() -> Args {
        Args(std::env::args().skip(1).collect())
    }

    /// The next argument, if it is no option. Read the options first: a value of an option
    /// looks like a word.
    pub fn word(&mut self) -> Option<String> {
        let is_word = |a: &&String| !a.starts_with("--") || *a == "--help";
        self.0.first().filter(is_word)?;
        Some(self.0.remove(0))
    }

    #[allow(dead_code)] // Not every feature set has a switch.
    pub fn switch(&mut self, name: &str) -> bool {
        let at = self.0.iter().position(|a| a == name);
        at.map(|i| self.0.remove(i)).is_some()
    }

    pub fn value(&mut self, name: &str) -> Result<Option<String>, Error> {
        let Some(i) = self.0.iter().position(|a| a == name) else {
            return Ok(None);
        };
        if self.0.get(i + 1).is_none_or(|v| v.starts_with("--")) {
            return Err(Usage(format!("{name} needs a value")).into());
        }
        self.0.remove(i);
        Ok(Some(self.0.remove(i)))
    }

    pub fn parse<T: FromStr>(&mut self, name: &str) -> Result<Option<T>, Error> {
        let Some(v) = self.value(name)? else {
            return Ok(None);
        };
        let v = v
            .parse()
            .map_err(|_| Usage(format!("{name}: wrong value {v}")))?;
        Ok(Some(v))
    }

    pub fn required<T: FromStr>(&mut self, name: &str) -> Result<T, Error> {
        let v = self.parse(name)?;
        Ok(v.ok_or(Usage(format!("{name} is missing")))?)
    }

    /// Fails if an argument is left.
    pub fn end(self) -> Result<(), Error> {
        match self.0.first() {
            Some(a) => Err(Usage(format!("unknown argument {a}")).into()),
            None => Ok(()),
        }
    }
}
