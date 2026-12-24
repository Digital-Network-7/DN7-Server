<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Mail</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

DN7 Mail is a planned self-hosted email service for Digital Network Seven. Each user will get a personal `username@dn7.cn` inbox in the DN7 Web App and sign in with their existing DN7 account.

> This repository is at the design stage. There is no runnable mail service yet, and personal inboxes are not available.

## First milestone · Personal inboxes

- Receive incoming mail and check unread counts, storage use, and delivery status.
- Read messages in the Web App and search by sender, subject, or date.
- Mark messages as read or unread, star or archive them, flag spam, and restore messages from the trash.
- Keep incoming attachments and show their names, sizes, and safety status. Downloads are planned for a later milestone.

## Receiving server alerts

Imagine setting your DN7 address as the destination for alerts from your cloud provider. Your inbox keeps receiving alerts even when you sign out on every device. When you sign back in, you can find an alert and archive it after resolving the issue.

DN7 Server will authenticate users and manage mailbox ownership and access. DN7 Mail will receive, store, and index messages. The DN7 Web App will display the inbox. Account verification and password recovery will continue to use a separate external email address.

## Longer-term plans

Full webmail will add composing, replying, forwarding, attachment downloads and uploads, and custom folders. Third-party email clients will connect through IMAP and SMTP submission.

## Related projects

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Core](https://github.com/Digital-Network-7/DN7-Core)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Mail/issues)
