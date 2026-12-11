//! Password-reset email delivery over authenticated SMTP.

use anyhow::{Context, Result};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::MailConfig;

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Mailer {
    pub fn from_config(config: &MailConfig) -> Result<Self> {
        let mut builder = if config.starttls {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
                .context("build STARTTLS SMTP transport")?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
        };
        builder = builder.port(config.port);
        if let (Some(username), Some(password)) = (&config.username, &config.password) {
            builder = builder.credentials(Credentials::new(username.clone(), password.clone()));
        }
        Ok(Self {
            transport: builder.build(),
            from: config
                .from
                .parse()
                .context("SMTP_FROM must be a valid mailbox")?,
        })
    }

    pub async fn send_password_reset(&self, to: &str, token: &str, public_url: &str) -> Result<()> {
        let recipient: Mailbox = to.parse().context("recipient mailbox")?;
        let body = format!(
            "A password reset was requested for your Skeptical account.\n\n\
             Reset token: {token}\n\n\
             Open Skeptical, choose \"Forgot password?\", and paste this token with a new password.\n\
             The token expires in 60 minutes. If you did not request this, ignore this email; \
             your password has not changed.\n\n{public_url}\n"
        );
        let email = Message::builder()
            .from(self.from.clone())
            .to(recipient)
            .subject("Reset your Skeptical password")
            .body(body)
            .context("build reset email")?;
        self.transport
            .send(email)
            .await
            .context("send reset email")?;
        Ok(())
    }
}
