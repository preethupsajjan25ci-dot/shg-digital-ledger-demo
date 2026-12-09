# SHG Digital Ledger (Website MVP)

A responsive, local-first web application for digitizing Self-Help Group (SHG) ledgers.

## Included
- Multiple Sanghas with isolated records (`Sangha code`).
- Platform setup/owner account creates Sanghas and their administrators.
- Sangha administrator adds members and loans, records savings deposits/withdrawals and confirms repayments.
- Member login is read-only; each member sees only their own ledger.
- Fixed flat/simple-interest loan calculation with a repayment schedule.
- Due/overdue status is never marked paid automatically.
- Payment confirmation updates ledger and creates a receipt.
- Member digital passbook, due reminders, admin financial summaries and CSV report.
- Kannada/English interface toggle (labels and core navigation).
- Password change for members and administrators.

## Requirements
Python 3.10+ recommended. Internet is needed only once to install Flask.

## Run on Windows / VS Code
1. Extract the ZIP.
2. Open the extracted `shg_digital_ledger` folder in VS Code.
3. Double-click `run.bat`, or use the VS Code terminal:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   python app.py
   ```
4. Open `http://127.0.0.1:5000`.

On first launch, the app shows a setup screen to create the **Platform Owner** account. Keep those credentials safe. The owner creates Sanghas and their administrator accounts. This is an account setup screen, not a public registration page.

## Login
- Admin/member: Sangha code + username + password.
- Platform owner: choose Owner login and enter username/password.

## Important behavior
- A due date passing changes an unpaid installment to **Overdue**, never **Paid**.
- Only an administrator recording and confirming payment marks it paid.
- Members cannot enter or edit financial transactions.
- The example interest calculation is flat/simple interest: `principal × annual rate × tenure in years`. SHGs may use different rules; confirm the actual policy before using real financial records.
- This MVP is a project prototype, not a regulated banking or emergency financial service. Back up `shg_ledger.db` regularly. For real deployment, add HTTPS, secure hosting, automated backups, stronger admin recovery, audit logging, and independent security review.

## Data
SQLite database `shg_ledger.db` is created automatically beside `app.py`.
