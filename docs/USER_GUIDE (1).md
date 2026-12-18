# CSIMS User Guide

This guide describes how to use the Cybersecurity Incident Management System (CSIMS) through its web interface. The system has two user roles. Every page shows the role of the signed-in user in the top bar, and the interface uses a purple colour for the Administrator and a blue colour for the Security Analyst. The permissions of the roles are summarised below.

**User roles and their permissions**

| Function | Security Analyst | Administrator |
|---|---|---|
| View the dashboard, the incident list, incident details and the incident history | Yes | Yes |
| Change the status and severity of incidents, add comments | Yes | Yes |
| Compare incidents, use the analytics page, download PDF reports | Yes | Yes |
| Change own password | Yes | Yes |
| Create a recovery code and reset own password with it | No | Yes |
| Create, deactivate, activate and delete user accounts, change roles, set temporary passwords | No | Yes |
| Enable and disable detection rules | No | Yes |

## 1. Initial setup

When the system is started for the first time, no account exists and every page opens the setup page. Enter a username and a password of at least eight characters, repeat the password and press Create Administrator. This account becomes the first Administrator. The next page shows a recovery code, for example K7QM-2XPA-9RTW-H4NC. It is shown only once: write it down or store it in a password manager, because it is needed if the Administrator forgets the password (see Section 9). Press Continue to Sign In and sign in with the new account; at this first sign-in, the Administrator also sets up two-factor authentication (Section 2). After that, the setup page is no longer available, and the system starts processing the dataset in the background. There is no public registration: all other accounts are created by the Administrator.

## 2. Signing in and changing the password

Open the system address in the browser, enter your username and password and press Sign In. If the username or the password is wrong, the same general message is shown. After five failed attempts in a row for one username, signing in with this username is blocked for five minutes, even with the correct password.

Two-factor authentication is required for every account. A phone with an authenticator app, for example Google Authenticator or Microsoft Authenticator, is needed. At the first sign-in, after the password, the system shows a QR code. In the app, add a new account and scan the QR code; if it cannot be scanned, type the key shown under it. Then enter the 6-digit code shown in the app and press Confirm and sign in. At every later sign-in, after the password, enter the current 6-digit code from the app and press Verify. A code is valid for about 30 seconds and can be used only once, and it must be entered within five minutes after the password. Wrong codes are counted together with wrong passwords. A user who has lost the phone asks the Administrator to set a temporary password (Section 10); after that, the app is set up again at the next sign-in.

A password created or reset by the Administrator is temporary. After signing in with it, the system opens the password change page, and no other page can be used until a new password is set. To change the password, enter the current password, then the new password twice. The new password must have at least eight characters and must be different from the current one. The password change page can also be opened at any time with the key icon at the bottom of the side menu. A Security Analyst who has forgotten the password asks the Administrator to set a temporary password (Section 10).

## 3. Dashboard

After signing in, the dashboard is opened. A panel at the top shows the role of the user: the Administrator sees links to user and rule management, and the Security Analyst sees the number of new incidents with the button Open new incidents. The cards at the top show the total number of incidents and the number of Critical, High, Medium and Low incidents. Below them, two panels show the number of incidents in each status and in each category; clicking a status or a category opens the incident list with this filter. The lower part of the page lists the ten newest incidents. The View button opens the details of an incident, and View all incidents opens the full list. While the dataset is being processed, new incidents are added to the page automatically without reloading it.

## 4. Incident list

The Incidents page in the side menu shows all incidents, newest first, 20 incidents per page. The search field finds incidents by their identifier, category, description or source record identifier. The lists Severities, Statuses and Categories filter the incidents. The time list filters by detection time: Any time, Last 15 minutes, Last hour or Last 24 hours. For another period, enter a start and an end date and time in the fields From and To. All times are shown in the local time of the organisation (Europe/Vilnius by default). Press Apply Filters to apply the filters and Reset to remove them. The filters are kept when you move between pages with the navigation at the bottom of the table. The button PDF report downloads a summary report of the incidents that match the current filters (Section 8). Each row contains the button View and, depending on the status of the incident, a button for the next step: Start, Resolve or Close. The check box at the beginning of each row selects the incident for comparison (Section 6).

## 5. Investigating an incident

The incident details page shows the basic information about the incident, the detection rules that created it, the comments and the incident history. The button PDF report at the top of the page downloads a report of this incident. The rules explain why the incident was created: each rule is shown with its code, for example EXP-001, its name, description, category and severity. Every incident goes through the statuses New, In Progress, Resolved and Closed in this order; a status cannot be skipped, and a closed incident cannot be opened again. A typical investigation consists of the following steps:

1. Open the incident and press Start Investigation. The status changes to In Progress.
2. Check the matched rules and the description, and record your findings in the field Add Investigation Comment; press Add Comment. Comments are shown with their author and time.
3. If the incident is more or less serious than the initial assessment, select another severity and press Update Severity.
4. When the investigation is finished, press Resolve Incident. The status changes to Resolved.
5. When no further action is needed, press Close Incident. The status changes to Closed.

The result of every action is shown as a short message at the top of the page. Every change of the status and of the severity and every comment is recorded in the Incident History at the bottom of the page, together with the user, the time and the old and new value. The history starts with the detection of the incident and shows how long it took to start, resolve and close the incident. The history cannot be changed.

## 6. Comparing incidents

In the incident list, select from two to five incidents with the check boxes; the selection is kept when you move to another page of the list. The button Compare selected shows the number of selected incidents and becomes active when at least two are selected. Clear selection removes the selection. The comparison page shows the number of selected incidents, the time between the first and the last one, the number of different features and the rules that all incidents have in common. The table below shows the incidents side by side, with their category, severity, status, detection time, matched rules and connection features, such as the protocol, the service and the number of sent bytes. Rows with different values are highlighted. Below the table, the incidents are counted by severity, category and status. The heading of each column opens the details of the incident.

## 7. Analytics

The Analytics page in the side menu shows how the number of incidents changes. Select the period (Last 15 minutes, Last hour, Last 6 hours, Last 24 hours or Last 7 days) and whether the period ends now or at the latest incident, and press Show. Use At the latest incident when the dataset was processed some time ago. The cards show the number of incidents in the selected and in the previous period, the change and the most frequent category. The chart Incidents over time compares both periods, and the charts and tables By category and By severity show the numbers for each category and severity level. An increase is shown in red and a decrease in green.

## 8. PDF reports

Two reports can be downloaded. The summary report is opened with the button PDF report on the Incidents page and contains the incidents that match the current filters: the key numbers, charts by severity, category and status and the 50 latest incidents. The incident report is opened with the button PDF report on the incident details page and contains all information about one incident, including its connection features, rules, comments and history. Both reports show who created them and when.

## 9. Password recovery (Administrator)

If the Administrator forgets the password, press Forgot password? on the sign-in page. Enter the username, the recovery code and the new password twice, and press Set New Password. Dashes, spaces and letter case in the code do not matter. The code works only once, so after signing in, create a new one: open the password change page, enter the current password in the Recovery code section and press Create New Recovery Code. The new code is shown once and the old code stops working. The same section shows whether you have an unused code. After five wrong codes, the account is blocked for five minutes, in the same way as after wrong passwords. Using the recovery code also resets two-factor authentication, so an Administrator who has lost the phone sets up the authenticator app again at the next sign-in.

## 10. Managing users (Administrator)

The Users page is available only to the Administrator. In the Create User form, enter a username, a temporary password of at least eight characters and the role, and press Create User. The new user must change the temporary password at the first sign-in. The System Users table lists all accounts and offers the following actions:

- Update – changes the role of the user to Administrator or Security Analyst;
- Reset – sets a new temporary password, for example when the user has forgotten the password or lost the phone; it also removes a sign-in block and resets two-factor authentication, so the user sets up the authenticator app again at the next sign-in. The note Two-factor authentication not set up shows users who have not done this yet;
- Deactivate and Activate – block the account or allow it again; a deactivated user cannot sign in;
- Delete – removes the account; if the user has written comments or has entries in the incident history, the account is anonymised and deactivated instead, so the history of investigations is kept.

To protect the system, the Administrator cannot deactivate or delete their own account, and the last active Administrator cannot be deactivated, deleted or given another role. Users who have not yet changed their temporary password are marked with Waiting for password change.

## 11. Managing detection rules (Administrator)

The Detection Rules page shows the five detection rules with their code, name, description, category, initial severity and status. Press Disable to stop using a rule, or Enable to use it again. The change applies to the following records without restarting the system; incidents that were already created remain stored.

## 12. Signing out

Press the sign-out icon at the bottom of the side menu. After signing out, the protected pages can be opened only after a new sign-in.
