# telegram-approvals

[![PyPI version](https://img.shields.io/pypi/v/trysac-telegram-approvals)](https://pypi.org/project/trysac-telegram-approvals/)
[![License: MIT](https://img.shields.io/pypi/l/trysac-telegram-approvals)](LICENSE)
[![CI](https://github.com/Trysac/u026-telegram-approvals/actions/workflows/ci.yml/badge.svg)](https://github.com/Trysac/u026-telegram-approvals/actions/workflows/ci.yml)

Human approval queue for agent actions with HMAC-signed Telegram inline buttons, approver allow list, expiry and a bounded audit trail

## Problem

## Problem

An agent that can post, pay or send messages on someone's behalf needs a human to approve those
actions before they happen, and Telegram inline buttons are a convenient place to ask. Wiring
that by hand usually means trusting whatever callback data comes back, checking the chat instead
of the person who pressed the button, and letting a late or repeated press change a decision.
This package keeps an in-memory approval queue: `ApprovalQueue.request` sends a message with
HMAC-signed Approve and Reject buttons, and `handle_callback` verifies the signature, checks the
presser against an allow list, decides each request at most once, expires requests after a TTL
and records an audit log. It does not include a Bot API client, webhooks, persistence or quorum
rules: you supply a `TelegramTransport`, and all state is lost on restart.

## Install

```sh
pip install trysac-telegram-approvals
# or
uv add trysac-telegram-approvals
```

Requires Python 3.10 or newer. No runtime dependencies.

## Usage

## Usage

```python
from datetime import datetime, timezone

from telegram_approvals import ApprovalError, ApprovalQueue
from telegram_approvals.testing import FakeTransport

transport = FakeTransport()  # offline double; use your own Bot API client in production
queue = ApprovalQueue(
    transport,
    chat_id=-1001,
    approver_ids=frozenset({42}),
    secret=b"replace-with-at-least-32-random-bytes",
    clock=lambda: datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc),
)

request = queue.request("Send invoice", "Email the November invoice to the client")
print(request.state.name)  # PENDING
approve_data = transport.sent[0].buttons[0][1]  # signed callback data of the Approve button

# A press by someone who is not an approver is refused.
try:
    queue.handle_callback("cb-1", approve_data, from_user_id=7)
except ApprovalError as exc:
    print(exc.code)  # unauthorized

decided = queue.handle_callback("cb-2", approve_data, from_user_id=42)
print(decided.state.name)  # APPROVED
print(decided.decided_by)  # 42

# A second press cannot change the decision.
try:
    queue.handle_callback("cb-3", approve_data, from_user_id=42)
except ApprovalError as exc:
    print(exc.code)  # already_decided

print(len(queue.audit_log()))  # 1
print(transport.answers[1].text)  # Approved
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) and [decisions](docs/decisions/)
- [Testing](docs/TESTING.md) and [security](docs/SECURITY.md)
- [Project record](docs/PROJECT.md) and [stack](docs/STACK.md)
- [Changelog](CHANGELOG.md) and [contributing guide](CONTRIBUTING.md)

## License

[MIT](LICENSE) (c) 2026 Miguel Gomez
