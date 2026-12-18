# CSIMS Developer Guide

This guide describes how to install, configure, start and maintain the Cybersecurity Incident Management System (CSIMS). It is intended for a developer or administrator who prepares the system for operation. The use of the system through the web interface is described in the user guide (docs/USER_GUIDE.md).

## 1. System requirements

The system was developed and tested on a computer with Windows 11, an AMD Ryzen 5 5625U processor and 16 GB of memory. A similar computer is sufficient; processing of the whole dataset file takes about 70 minutes and the database needs about 12 MB of disk space. The following software is required:

- Python 3.10 or newer (the system was tested with Python 3.13.2);
- Git and Git LFS, because the dataset files in the repository are stored with Git Large File Storage;
- the Python packages listed in requirements.txt: Flask 3.1.3, Werkzeug 3.1.9, Flask-WTF 1.2.2, Pandas 3.1.0, fpdf2 2.9.0 (PDF reports), pyotp 2.12.5 and segno 1.6.6 (two-factor authentication and its QR code) and their dependencies;
- a modern web browser (the system was tested in Brave).

SQLite is included in Python, so no separate database server has to be installed. The Chart.js 4.4.1 library for the charts is stored in static/js/, so the system also works without internet access.

## 2. Project structure

The main parts of the project are shown below.

**Structure of the CSIMS project**

| File or folder | Content |
|---|---|
| app.py | Flask application: routes, authentication with two-factor authentication, access control, password recovery, comparison of incidents, background start of dataset processing |
| analytics.py | Counting of incidents for the analytics page (current and previous period) |
| reports.py | Creation of the summary and incident PDF reports with fpdf2 |
| mfa.py | Two-factor authentication: creation of the secret key, the QR code and the check of one-time codes |
| detection/ | Detection rules (rules.py), thresholds (config.py) and the Detection Engine (engine.py) |
| dataset/ | Dataset loader (loader.py), record-by-record processing (processor.py) and the calibration script (calibrate_rules.py) |
| storage/ | Database schema (schema.sql) and database functions (db.py), including the conversion of the stored UTC times into the local time |
| templates/, static/ | HTML templates (including partials/role_badge.html), the stylesheet, the JavaScript file preserve-scroll.js and the Chart.js library |
| data/ | UNSW-NB15_1.csv and UNSW-NB15_features.csv |
| evaluation/ | Script run_evaluation.py for evaluating the rules on the whole file and its results |
| tests/ | 177 automated tests in 19 test files |

## 3. Installation

The installation steps for Windows PowerShell are the following:

1. Install Git LFS once on the computer and download the project:
```powershell
git lfs install
git clone https://github.com/sssalekh/csims.git
cd csims
```

2. Check that data/UNSW-NB15_1.csv is about 160 MB (169,000,000 bytes) in size. If it is only a few hundred bytes, the dataset was not downloaded by Git LFS; run git lfs pull.

3. Then create a virtual environment and install the required packages:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 4. Configuration

The application is configured with environment variables. Only the secret key is required; without it, the application stops with the error “CSIMS_SECRET_KEY environment variable is not configured”.

**Environment variables of CSIMS**

| Variable | Required | Purpose |
|---|---|---|
| CSIMS_SECRET_KEY | Yes | Secret key used to sign user sessions. It must stay the same between restarts, otherwise all users are signed out. |
| CSIMS_HTTPS | No | Value 1 adds the Secure attribute to the session cookie. Use it only when the application runs behind HTTPS. |
| CSIMS_HOST | No | Network address on which the application accepts connections. The default 127.0.0.1 allows access only from the same computer; 0.0.0.0 allows access from other computers in the local network. |
| CSIMS_PORT | No | Port of the application, 5000 by default. |
| CSIMS_DEBUG | No | Value 1 enables the Flask debugger. It must not be used outside development. |
| CSIMS_TIMEZONE | No | Time zone in which times are shown, Europe/Vilnius by default. The database always stores times in UTC. |

A random secret key can be created and set for the current PowerShell session with the following command:

```powershell
$env:CSIMS_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

To keep the same key after the computer is restarted, save the generated value and set it again before each start, or set it as a user environment variable in Windows.

## 5. Starting the system

1. Activate the virtual environment and set CSIMS_SECRET_KEY as described above.
2. Start the application from the project folder with the command python app.py.
3. Open http://127.0.0.1:5000 in the browser. While no Administrator exists, every page opens the initial setup page (/setup), where the first Administrator account is created. After the account is created, a one-time recovery code is shown; it must be stored in a safe place, because it is needed if the Administrator forgets the password.
4. To allow other computers in the local network to open the system, set CSIMS_HOST to 0.0.0.0 before the start, find the address of the computer with the command ipconfig (IPv4 Address, for example 192.168.1.50) and allow the port in the Windows firewall for private networks. The other computers then open the address http://192.168.1.50:5000 in the browser; they do not need any other software.

```powershell
$env:CSIMS_HOST = "0.0.0.0"
python app.py
```

5. After the first Administrator has been created, dataset processing starts automatically in the background. New incidents appear in the web interface while processing continues.

When the whole file has been processed, the application writes the file .dataset_processed in the project folder. On the next start, the file is not processed again unless the dataset file has changed. If the application is stopped during processing, the file is processed again from the beginning after the next start; incidents that were already saved are kept and no duplicates are created.

## 6. Database

The SQLite database csims_v2.db is created automatically in the project folder at the first start, together with the six tables users, incidents, detection_rules, incident_comments, incident_rules and incident_history. The database is not stored in the Git repository. To make a backup, stop the application and copy the file csims_v2.db. To start again with an empty system, stop the application and delete or rename csims_v2.db and .dataset_processed; at the next start, a new database is created and the initial setup page is shown.

## 7. Detection rules and thresholds

The five detection rules are defined in detection/rules.py, and their thresholds are stored in the DETECTION_THRESHOLDS dictionary in detection/config.py. The Administrator can enable or disable rules in the web interface, but changing a condition or a threshold requires a change of these files and a restart of the application. New thresholds can be selected with the calibration script, and the effect of the rules on the whole file can be checked with the evaluation script:

```powershell
python dataset/calibrate_rules.py
python evaluation/run_evaluation.py
```

The calibration script does not change the configuration automatically; the selected values must be reviewed and copied into DETECTION_THRESHOLDS by the developer. The results of both scripts are saved as CSV files in dataset/calibration_results/ and evaluation/results/.

## 8. Automated tests

The automated tests are run from the project folder with the command below. Each test uses its own temporary database, so the tests do not change the data of the running application. All 177 tests must pass.

```powershell
python -m unittest discover -s tests -v
```

## 9. Deployment in a network

The built-in Flask server is intended only for local use and demonstration. For a demonstration in a local network, the built-in server can be started with CSIMS_HOST=0.0.0.0 as described in Section 5. Without HTTPS, passwords are sent through the network unencrypted, so for regular use in a company network the application should be run with a production WSGI server behind an HTTPS reverse proxy, with a permanent CSIMS_SECRET_KEY, CSIMS_HTTPS=1 and without CSIMS_DEBUG.

## 10. Common problems

**Common problems and their solutions**

| Problem | Solution |
|---|---|
| The application stops with “CSIMS_SECRET_KEY environment variable is not configured” | Set CSIMS_SECRET_KEY in the same PowerShell window before python app.py. |
| “Dataset file not found” or a parsing error at start | Check that both CSV files are in data/ and were downloaded with git lfs pull. |
| All users are signed out after a restart | A new secret key was generated. Use the same CSIMS_SECRET_KEY value for every start. |
| A user cannot sign in for five minutes after wrong passwords | Wait five minutes or let the Administrator set a new temporary password, which removes the lock. |
| A user has lost the phone with the authenticator app | The Administrator sets a temporary password for the user with Reset; this also resets two-factor authentication. An Administrator without another Administrator uses the recovery code, which resets it too. |
| The verification code is always refused | Check that the time on the phone is set automatically; the code is accepted only if the clocks of the phone and the computer differ by less than about 30 seconds. |
| The Administrator has forgotten the password | Use Forgot password? on the sign-in page with the recovery code. If another Administrator exists, they can also set a temporary password. |
| The Administrator has lost both the password and the recovery code, and no other Administrator exists | Stop the application and set a temporary password directly in the database with the command below, then sign in, set up two-factor authentication again, change the password and create a new recovery code. |
| Other computers cannot open the system | Check that CSIMS_HOST is set to 0.0.0.0, that the computers are in the same network, that the correct IPv4 address is used and that the Windows firewall allows port 5000. |
| Port 5000 is already in use | Stop the other program that uses the port or the previous instance of CSIMS. |

The command for setting a temporary password directly in the database (replace admin with the username and choose a temporary password of at least eight characters):

```powershell
python -c "import sqlite3; from werkzeug.security import generate_password_hash as h; c=sqlite3.connect('csims_v2.db'); c.execute('UPDATE users SET password_hash=?, must_change_password=1, totp_secret=NULL, totp_last_step=NULL WHERE username=?', (h('TempPass123'), 'admin')); c.commit()"
```
