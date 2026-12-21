//! DNS lookup purposes and the purposes a configured name server serves.
//!
//! Magic V2Ray's Xray-core fork lets `dns.servers` entries restrict themselves
//! to particular kinds of lookup (`routing`, `outbound`, `hijack`). The caller
//! chooses the purpose of each lookup; it is never derived from the domain.

use std::ops::BitOr;

/// The kind of lookup a caller is making, used to select name servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DnsLookupPurpose {
    /// The caller did not state a purpose; every name server serves it.
    #[default]
    Any,
    /// Resolving the target of a routing rule (`IPIfNonMatch` / `IPOnDemand`).
    Routing,
    /// Resolving an address an outbound is about to dial.
    Outbound,
    /// Answering DNS traffic captured by the DNS outbound.
    Hijack,
}

impl DnsLookupPurpose {
    /// Lower-case name used in configuration and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Routing => "routing",
            Self::Outbound => "outbound",
            Self::Hijack => "hijack",
        }
    }

    const fn bit(self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Routing => Some(1),
            Self::Outbound => Some(2),
            Self::Hijack => Some(4),
        }
    }
}

/// The set of lookup purposes a configured name server is restricted to.
///
/// The empty set means the server serves every purpose, as in the fork.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DnsServerPurposes(u8);

impl DnsServerPurposes {
    pub const NONE: Self = Self(0);
    pub const ROUTING: Self = Self(1);
    pub const OUTBOUND: Self = Self(2);
    pub const HIJACK: Self = Self(4);
    pub const ALL: Self = Self(7);

    /// Builds a set from raw bits, rejecting bits outside the known purposes.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Adds one purpose (ignoring [`DnsLookupPurpose::Any`]).
    pub fn insert(&mut self, purpose: DnsLookupPurpose) {
        if let Some(bit) = purpose.bit() {
            self.0 |= bit;
        }
    }

    pub const fn contains_purpose(self, purpose: DnsLookupPurpose) -> bool {
        match purpose.bit() {
            Some(bit) => self.0 & bit != 0,
            None => false,
        }
    }

    /// Whether a lookup made for `purpose` may use a server with this set.
    ///
    /// Unspecific lookups and unscoped servers serve every purpose.
    pub const fn serves(self, purpose: DnsLookupPurpose) -> bool {
        match purpose.bit() {
            None => true,
            Some(bit) => self.0 == 0 || self.0 & bit != 0,
        }
    }

    /// Whether a server with this set is dedicated to `purpose`: configured
    /// for it specifically, and with no domain rules narrowing it further.
    pub const fn dedicated_to(self, purpose: DnsLookupPurpose) -> bool {
        match purpose.bit() {
            Some(bit) => self.0 & bit != 0,
            None => false,
        }
    }
}

impl BitOr for DnsServerPurposes {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl From<DnsLookupPurpose> for DnsServerPurposes {
    fn from(purpose: DnsLookupPurpose) -> Self {
        let mut purposes = Self::NONE;
        purposes.insert(purpose);
        purposes
    }
}
