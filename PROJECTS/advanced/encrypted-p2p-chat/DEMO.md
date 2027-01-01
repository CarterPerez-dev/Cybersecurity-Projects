<!-- ©AngelaMos | 2026 -->
<!-- DEMO.md -->

<div align="center">

```ruby
███████╗███╗   ██╗ ██████╗██████╗ ██╗   ██╗██████╗ ████████╗███████╗██████╗
██╔════╝████╗  ██║██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔════╝██╔══██╗
█████╗  ██╔██╗ ██║██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   █████╗  ██║  ██║
██╔══╝  ██║╚██╗██║██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██╔══╝  ██║  ██║
███████╗██║ ╚████║╚██████╗██║  ██║   ██║   ██║        ██║   ███████╗██████╔╝
╚══════╝╚═╝  ╚═══╝ ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝   ╚══════╝╚═════╝
```

**Demo & Preview**

<br>

```ruby
just start    then open    http://localhost:38180
```

<br>

[Register](#register) | [Login](#login) | [New Conversation](#new-conversation) | [Empty Conversation](#empty-conversation) | [First Message](#first-message) | [Encrypted Messaging](#encrypted-messaging) | [Safety Number](#safety-number) | [Mobile View](#mobile-view)

</div>

---

### Register

Account creation with a WebAuthn passkey. Username and display name are the only fields, and no password is ever entered or stored

![Register](assets/images/register.png)

---

### Login

Passkey sign-in with an optional username. Leave it blank and the authenticator offers the accounts it knows for this site

![Login](assets/images/login.png)

---

### New Conversation

Search finds people by username or display name. Their encryption keys are fetched later, when you send them the first message

![New Conversation](assets/images/new-conversation.png)

---

### Empty Conversation

A new conversation with the other person's name, username, and presence in the header. Anybody can pick "Bob" as a display name, but only one account is @bob. The server cannot read messages, so the text you read here comes from your own browser. It does know who writes to whom and when

![Empty Conversation](assets/images/empty-conversation.png)

---

### First Message

The first message is encrypted in the sender's browser with a key derived from the recipient's published keys, then pushed over WebSocket. The server passes it on without being able to read it, but it knows who wrote to whom and when

![First Message](assets/images/first-message.png)

---

### Encrypted Messaging

A live conversation with a time on every message. The lock on each bubble is a label, since every message is encrypted

![Encrypted Messaging](assets/images/chat.png)

---

### Safety Number

The way to check that nobody sits in between. Both people see the same 60 digits if each of them has the real keys of the other. The button in the chat header opens the dialog, and the comparing happens over a call or in person

![Safety Number](assets/images/safety-number.png)

---

### Mobile View

On a small screen the sidebar lies on top of the chat and closes when you pick a conversation. The menu button brings it back. Browsers only allow passkeys on `localhost` or over https, so opening the app from a phone needs an https address

![Mobile View](assets/images/mobile.png)
