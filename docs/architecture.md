# Architecture and delivery notes

## Current shape

The application is a modular monolith. `api/app.py` provides versioned JSON APIs backed by a relational schema. SQLite is used for a zero-service local start; the API should be moved to PostgreSQL before multi-instance or public production operation. The browser client is a React + TypeScript + Vite single-page app. Docker Compose runs both locally with a persistent SQLite volume.

All business resources are keyed to a business tenant. `memberships` is checked on business dashboard, service management, inbox, schedule and booking decision routes. Customers can access only their own conversations and bookings. Message reads and sends re-check conversation ownership or active membership. A booking request is distinct from a confirmation, and approval checks confirmed time overlap again. Service name, duration and price are copied into the booking at request time.

## API map

- `POST /api/v1/auth/register`, `POST /auth/login`, `GET /auth/me`
- `GET /my/businesses`, `GET /businesses`, `GET /businesses/{id}`, service list/create/archive
- `POST /appointments/requests`, availability search, list, approve/reject/cancel/complete/no-show
- Conversations and persisted messages; customer/business scoping is checked on every conversation operation
- Idempotency key support for booking create; audit and notification records for key booking actions
- `POST /businesses/{id}/schedule-reviews/generate` creates one review per tenant/date and sets a 5 PM local deadline

Interactive OpenAPI docs are available at `/docs` in development.

## Local development

See the root README. Demo seed accounts are generated only into an empty local database. Set `LOCALDESK_DEMO_SEED=false` outside local development. Set a unique random `LOCALDESK_SECRET`; the development fallback is not safe for deployment.

## Production readiness gates

This is a substantial runnable MVP foundation, not a production launch approval. Before serving real customers:

1. Replace SQLite with PostgreSQL, migrations and tested transaction/locking strategy; add Redis/managed job queue and a single-leader schedule/reminder worker.
2. Use managed secrets, TLS, production CORS origins, short-lived revocable sessions with refresh rotation, email/phone verification, MFA for platform administrators and risk-based rate limits.
3. Add staff availability/leave, location/resource constraints, holiday/blocked time, cancellation windows, reschedule proposal/acceptance, schedule item decisions, late-booking workflow and notification retry/deduplication worker.
4. Connect a transactional email/push provider, delivery receipts and bounce/failure monitoring. Current notifications are durable in-app records only.
5. Add WebSockets (the current inbox refreshes by polling), unread/read receipts, message retention/deletion controls, abuse reporting and audited support access.
6. Add privacy notice, consent versions, export/deletion processes, retention policy, incident response, backups/restore drill and monitoring.
7. Add automated authorization/concurrency/time-zone tests, accessibility audit, dependency scanning, CI/CD, Android Expo client and deployment environments.
8. Complete legal, privacy and security review for the chosen jurisdiction and any clinic customers. AI, file attachments, payments, WhatsApp and telephony are not enabled here.

No clinic-specific sensitive health information should be collected in this MVP. Do not use real customer data until the gates above have been addressed.
