# Shared Kid Expenses

A private web app for two co-parents to log shared kid expenses, keep the receipts, and see who owes whom each month.

- Upload a receipt photo or PDF. With Google Cloud Vision turned on, the amount, date and provider fill in for you to check.
- Pick the child, the category (Health/Medical or Other) and who paid. The other parent's share (50% by default) is worked out to the cent.
- Each month shows one line: who owes whom, and how much. Earlier months that aren't marked paid are listed at the top.
- "Mark month as paid" locks that month. "Download for Excel" gives the month's list and totals as a spreadsheet file.
- The same amount, child and date is flagged as a possible duplicate before it saves.

## Files

| File | What it is |
| --- | --- |
| `server.js` | The app's server (Node + Express) |
| `receipt.js` | Reads amount, date and provider from a receipt's text |
| `db/schema.sql` | Database tables, created automatically on start |
| `public/index.html` | The app's page |
| `package.json`, `package-lock.json` | The packages the app needs |

## Settings (Railway Variables)

| Name | Value |
| --- | --- |
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` (use your database service's name) |
| `VISION_API_KEY` | Optional. A Google Cloud API key limited to the Cloud Vision API. Without it, receipts are saved but not read. |

## First run

Open the app's address. The first visit shows a one-time setup page: both parents' names, emails and passwords, and the kids' names. After that, setup is closed for good and each parent signs in with their own password (and can change it under their name, top right).

Check the app is healthy at `/api/health`.
