# CSIMS User Guide

This guide describes how to use the Cybersecurity Incident Management System (CSIMS) through its web interface. The system has two user roles. Their permissions are summarised below.

**User roles and their permissions**

| Function | Security Analyst | Administrator |
|---|---|---|
| View the dashboard, the incident list and incident details | Yes | Yes |
| Change the status and severity of incidents, add comments | Yes | Yes |
| Change own password | Yes | Yes |
| Create, deactivate, activate and delete user accounts, change roles, set temporary passwords | No | Yes |
| Enable and disable detection rules | No | Yes |

## 1. Initial setup

When the system is started for the first time, no account exists and every page opens the setup page. Enter a username and a password of at least eight characters, repeat the password and press Create Administrator. This account becomes the first Administrator. After that, the setup page is no longer available, and the system starts processing the dataset in the background. There is no public registration: all other accounts are created by the Administrator.

## 2. Signing in and changing the password

Open the system address in the browser, enter your username and password and press Sign In. If the username or the password is wrong, the same general message is shown. After five failed attempts in a row for one username, signing in with this username is blocked for five minutes, even with the correct password.

A password created or reset by the Administrator is temporary. After signing in with it, the system opens the password change page, and no other page can be used until a new password is set. To change the password, enter the current password, then the new password twice. The new password must have at least eight characters and must be different from the current one. The password change page can also be opened at any time with the key icon at the bottom of the side menu.

## 3. Dashboard

After signing in, the dashboard is opened. The cards at the top show the total number of incidents and the number of Critical, High, Medium and Low incidents. Below them, two panels show the number of incidents in each status and in each category; clicking a status or a category opens the incident list with this filter. The lower part of the page lists the ten newest incidents. The View button opens the details of an incident, and View all incidents opens the full list. While the dataset is being processed, new incidents are added to the page automatically without reloading it.

## 4. Incident list

The Incidents page in the side menu shows all incidents, newest first, 20 incidents per page. The search field finds incidents by their identifier, category, description or source record identifier. The lists Severities, Statuses and Categories filter the incidents; press Apply Filters to apply them and Reset to remove them. The navigation at the bottom of the table moves between pages. Each row contains the button View and, depending on the status of the incident, a button for the next step: Start, Resolve or Close.

## 5. Investigating an incident

The incident details page shows the basic information about the incident, the detection rules that created it and the comments. The rules explain why the incident was created: each rule is shown with its code, for example EXP-001, its name, description, category and severity. Every incident goes through the statuses New, In Progress, Resolved and Closed in this order; a status cannot be skipped, and a closed incident cannot be opened again. A typical investigation consists of the following steps:

1. Open the incident and press Start Investigation. The status changes to In Progress.
2. Check the matched rules and the description, and record your findings in the field Add Investigation Comment; press Add Comment. Comments are shown with their author and time.
3. If the incident is more or less serious than the initial assessment, select another severity and press Update Severity.
4. When the investigation is finished, press Resolve Incident. The status changes to Resolved.
5. When no further action is needed, press Close Incident. The status changes to Closed.

The result of every action is shown as a short message at the top of the page.

## 6. Managing users (Administrator)

The Users page is available only to the Administrator. In the Create User form, enter a username, a temporary password of at least eight characters and the role, and press Create User. The new user must change the temporary password at the first sign-in. The System Users table lists all accounts and offers the following actions:

- Update – changes the role of the user to Administrator or Security Analyst;
- Reset – sets a new temporary password, for example when the user has forgotten the password; it also removes a sign-in block;
- Deactivate and Activate – block the account or allow it again; a deactivated user cannot sign in;
- Delete – removes the account; if the user has written comments, the account is anonymised and deactivated instead, so the history of investigations is kept.

To protect the system, the Administrator cannot deactivate or delete their own account, and the last active Administrator cannot be deactivated, deleted or given another role. Users who have not yet changed their temporary password are marked with Waiting for password change.

## 7. Managing detection rules (Administrator)

The Detection Rules page shows the five detection rules with their code, name, description, category, initial severity and status. Press Disable to stop using a rule, or Enable to use it again. The change applies to the following records without restarting the system; incidents that were already created remain stored.

## 8. Signing out

Press the sign-out icon at the bottom of the side menu. After signing out, the protected pages can be opened only after a new sign-in.
