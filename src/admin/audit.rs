//! An operation is authorized, applied and recorded by one SQLite owner.
use super::Role;
use crate::error::Result;
use rusqlite::{Transaction, params};
use serde::Deserialize;

#[derive(Clone, Copy)]
pub(super) enum Action {
    Provision,
    Login,
    Logout,
    Me,
    Overview,
    Accounts,
    AccountState,
    MembershipRead,
    MembershipChange,
    MembershipReplay,
    BudgetRead,
    BudgetSnapshot,
    BudgetStop,
    BudgetDrain,
    BudgetResume,
    BudgetReplay,
    Operators,
    OperatorAccess,
    Audit,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Provision => "operator.provision",
            Self::Login => "login",
            Self::Logout => "logout",
            Self::Me => "me",
            Self::Overview => "overview",
            Self::Accounts => "accounts.list",
            Self::AccountState => "account.state",
            Self::MembershipRead => "membership.read",
            Self::MembershipChange => "membership.change",
            Self::MembershipReplay => "membership.replay",
            Self::BudgetRead => "budget.read",
            Self::BudgetSnapshot => "budget.snapshot",
            Self::BudgetStop => "budget.stop",
            Self::BudgetDrain => "budget.drain",
            Self::BudgetResume => "budget.resume",
            Self::BudgetReplay => "budget.replay",
            Self::Operators => "operators.list",
            Self::OperatorAccess => "operator.access",
            Self::Audit => "audit.list",
        }
    }
    pub(super) fn allowed(self, role: Role) -> bool {
        match self {
            Self::Provision | Self::Login => false,
            Self::Logout | Self::Me | Self::Overview => true,
            Self::Accounts | Self::AccountState => {
                matches!(role, Role::Support | Role::Administrator)
            }
            Self::BudgetRead => matches!(role, Role::Observer | Role::Administrator),
            Self::Operators
            | Self::BudgetSnapshot
            | Self::BudgetStop
            | Self::BudgetDrain
            | Self::BudgetResume
            | Self::BudgetReplay
            | Self::OperatorAccess
            | Self::MembershipRead
            | Self::MembershipChange
            | Self::MembershipReplay => role == Role::Administrator,
            Self::Audit => matches!(role, Role::Auditor | Role::Administrator),
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
pub(super) enum Reason {
    Security,
    Request,
    Review,
}

impl TryFrom<String> for Reason {
    type Error = &'static str;
    fn try_from(raw: String) -> std::result::Result<Self, Self::Error> {
        match raw.as_str() {
            "security" => Ok(Self::Security),
            "request" => Ok(Self::Request),
            "review" => Ok(Self::Review),
            _ => Err("invalid reason"),
        }
    }
}

impl Reason {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Request => "request",
            Self::Review => "review",
        }
    }
}

pub(super) struct Event {
    pub action: Action,
    subject: Option<String>,
    reason: Option<Reason>,
    before: Option<String>,
    after: Option<String>,
}

impl Event {
    pub fn new(action: Action) -> Self {
        Self {
            action,
            subject: None,
            reason: None,
            before: None,
            after: None,
        }
    }
    pub fn subject(mut self, id: &str) -> Self {
        self.subject = Some(id.to_string());
        self
    }
    pub fn reason(mut self, reason: Reason) -> Self {
        self.reason = Some(reason);
        self
    }
    pub fn change(mut self, from: Option<&str>, to: &str) -> Self {
        self.update(from, to);
        self
    }
    pub fn update(&mut self, from: Option<&str>, to: &str) {
        self.before = from.map(str::to_string);
        self.after = Some(to.to_string());
    }
    pub fn record(
        &self,
        tx: &Transaction<'_>,
        now: i64,
        actor: Option<&str>,
        outcome: &str,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO admin_events(occurred_at,actor_id,action,outcome,subject_id,reason,previous,current)
        VALUES(?,?,?,?,?,?,?,?)",
            params![
                now,
                actor,
                self.action.name(),
                outcome,
                self.subject,
                self.reason.map(Reason::name),
                self.before,
                self.after
            ],
        )?;
        Ok(())
    }
}
