# 🛡️ SOC Threat Monitor
### Interactive Security Operations Center Dashboard | Python | Streamlit | Threat Detection

**SOC Threat Monitor** is a Python-based cybersecurity application designed to analyze authentication logs, identify suspicious login behavior, investigate security alerts, and visualize potential threats.

The project began as a command-line suspicious login detection system using real authentication data from Los Alamos National Laboratory (LANL). It has since evolved into an interactive, publicly deployed SOC monitoring application.

### 🌐 Live Demo

**[Launch SOC Threat Monitor](https://soc-threat-monitor-vaishnavi.streamlit.app)**

**[View GitHub Repository](https://github.com/vaishnavivangara/SOC-Login-Detection)**

Visitors can explore the application through its interactive dashboard and sample authentication data without downloading the original LANL datasets.

---

## 🚀 Key Features

The application includes seven sections:

| Module | Functionality |
|---|---|
| 📊 Dashboard | Displays an overview of security alerts and authentication activity |
| 📤 Upload & Analyze | Accepts CSV authentication logs, supports column mapping, and runs threat detection |
| ⚙️ Detection Rules | Explains detection logic and configurable thresholds |
| 🔎 Investigation Center | Supports investigation of generated security alerts |
| 🌐 Network Explorer | Visualizes relationships between computers and authentication activity |
| 🎓 SOC Training Lab | Provides interactive security analysis exercises |
| 📄 Reports | Generates downloadable security reports |

### Flexible CSV Log Processing

The application includes a log normalization module that:

- Recognizes common variations in authentication log column names.
- Suggests mappings to a standardized schema.
- Allows users to manually adjust column mappings.
- Normalizes supported authentication event values.
- Displays a normalized data preview before analysis.

This makes the application more flexible than a detector that accepts only one fixed CSV format.

---

## 🔍 Threat Detection Engine

The system includes three authentication-focused detection capabilities.

### 1. Suspicious Failed Login Detection

Detects repeated failed authentication attempts using a sliding time window.

The original detector uses:

- A threshold of five failed login events.
- A 300-second detection window.
- Source computer and account correlation.
- A 300-second alert cooldown.

This approach can help identify potentially suspicious authentication patterns while reducing repeated alerts.

### 2. Password Spraying Detection

Identifies authentication failure patterns involving multiple accounts.

The advanced detection engine includes a configurable account threshold, with a default of five accounts.

### 3. Successful Login After Repeated Failures

Identifies successful authentication activity following multiple failed login attempts.

The advanced detection engine includes a configurable failure threshold, with a default of three failures.

**Important:** Generated alerts indicate potentially suspicious activity, not confirmed security compromises.

---

## 📊 Real-World Dataset Analysis

The original research component uses the **Los Alamos National Laboratory (LANL)** authentication and labeled red-team datasets.

### Authentication Log Analysis

| Metric | Result |
|---|---:|
| Authentication records analyzed | 1,000,000 |
| Security alerts generated | 126 |
| Unique alerted source computers | 10 |
| Unique alerted source accounts | 10 |
| Invalid records | 0 |

These figures represent the original offline LANL analysis, not the number of events processed by every visitor to the deployed dashboard.

### Red-Team Event Correlation

| Metric | Result |
|---|---:|
| Red-team records loaded | 749 |
| Unique red-team signatures | 715 |
| Exact matches in extracted authentication window | 2 |

The two matched authentication events were successful logons involving source computer `C17693`.

This finding highlights an important limitation of failed-login-only detection: malicious activity can also involve successful authentication.

The red-team correlation component uses exact matches across timestamps, source accounts, source computers, and destination computers. It is not an independent method for discovering previously unknown attacks.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Authentication log processing and detection logic |
| Streamlit | Interactive web application |
| Pandas | Data manipulation and CSV analysis |
| NumPy | Numerical processing |
| Plotly | Interactive charts |
| NetworkX | Network relationship modeling |
| PyVis | Interactive network visualization |
| ReportLab | PDF report generation |
| Git and GitHub | Version control and source code hosting |
| Streamlit Community Cloud | Public application deployment |

Additional Python standard-library modules support compressed file processing, sliding-window detection, and automated testing.

---

## 🏗️ Project Architecture

```text
Authentication Data
       |
       v
CSV Upload / LANL Dataset Processing
       |
       v
Column Mapping & Log Normalization
       |
       v
Authentication Event Validation
       |
       v
Threat Detection Engine
       |
       +-- Repeated Failed Logins
       |
       +-- Password Spraying
       |
       +-- Success After Failures
       |
       v
Security Alerts
       |
       +-- Dashboard
       +-- Investigation Center
       +-- Network Explorer
       +-- Security Reports
```

The deployed application provides an interactive interface for exploring authentication activity, while the original research scripts support offline LANL dataset analysis.

---

## 📁 Project Structure

```text
SOC-Login-Detection/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── .streamlit/
│   └── config.toml
├── scripts/
│   ├── detection_engine.py
│   ├── advanced_detection.py
│   ├── log_normalizer.py
│   ├── network_explorer.py
│   ├── training_lab.py
│   ├── training_lab_ui.py
│   ├── report_generator.py
│   └── [additional LANL analysis scripts]
├── tests/
│   ├── test_detection.py
│   └── test_advanced_detection.py
├── logs/
└── reports/
```

Large raw authentication datasets and local development files are excluded from the public repository.

---

## 💻 Running Locally

### 1. Clone the Repository

```bash
git clone https://github.com/vaishnavivangara/SOC-Login-Detection.git
cd SOC-Login-Detection
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows, use the appropriate virtual environment activation command.

### 3. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Start the Application

```bash
streamlit run app.py
```

Streamlit will display a local URL, typically:

```text
http://localhost:8501
```

### 5. Explore the Dashboard

Use the sample authentication dataset or upload a compatible CSV file.

The normalized authentication schema includes:

```text
timestamp
source_computer
source_account
destination_computer
event_type
outcome
```

For offline LANL research, download the datasets from an authorized source and follow the relevant analysis scripts.

---

## 🧪 Automated Testing

The project includes tests for authentication detection behavior, including:

- Below-threshold authentication activity
- Detection threshold boundaries
- Sliding-window expiration
- Alert cooldown behavior
- Successful authentication handling
- Account isolation
- Source computer isolation
- Prevention of double-counting
- Non-login event handling

Additional tests cover advanced detection functionality.

Run the test suite with:

```bash
python -m pytest tests/ -v
```

---

## 🔐 Security Findings

The original LANL analysis identified repeated failed authentication activity across several source computer and account combinations.

However, repeated authentication failures are not necessarily malicious. They may also result from incorrect credentials, configuration problems, or automated processes.

The separate red-team correlation analysis identified two successful authentication events matching labeled red-team activity.

Together, these findings demonstrate why security monitoring benefits from combining behavioral detection, contextual investigation, and labeled threat information.

---

## ⚠️ Limitations

- Authentication anomalies do not automatically confirm malicious activity.
- Detection thresholds may require adjustment for different environments.
- False positives and false negatives are possible.
- The original LANL analysis used a subset of the complete authentication dataset.
- Exact red-team correlation depends on available labeled reference data.
- CSV normalization supports recognized formats and may require manual mapping for unfamiliar schemas.
- The application is an educational SOC analysis tool, not a replacement for a production SIEM or endpoint detection platform.

---

## 🔮 Future Improvements

- Expand support for additional authentication log formats.
- Add more behavioral detection techniques.
- Introduce severity-based alert prioritization.
- Improve detection evaluation using labeled datasets.
- Add richer investigation timelines.
- Integrate with external security monitoring platforms.
- Expand automated testing and deployment validation.

---

## 🎯 Skills Demonstrated

**Security Operations**
- Authentication log analysis
- Suspicious activity detection
- SOC alert investigation
- Security event correlation

**Security Engineering**
- Rule-based threat detection
- Sliding-window algorithms
- Data normalization
- Automated testing

**Software Development**
- Python programming
- Interactive dashboard development
- Data visualization
- PDF report generation
- Git-based version control
- Cloud deployment

---

## 📚 Project Purpose

This project was developed as a hands-on cybersecurity portfolio project to explore how SOC analysts and security engineers process authentication telemetry, identify suspicious patterns, and investigate alerts.

The LANL datasets are used for educational security research and are not distributed with this repository.

---

**🌐 [Try the Live SOC Threat Monitor](https://soc-threat-monitor-vaishnavi.streamlit.app)**
### 📸 Dashboard Preview

![SOC Threat Monitor Dashboard](screenshots/dashboard.png)

### 📸 Application Screenshots

#### 1. Security Operations Dashboard
![SOC Threat Monitor Dashboard](screenshots/dashboard.png)

#### 2. Upload & Analyze
![Authentication Log Analysis](screenshots/upload-analysis.png)

#### 3. Network Explorer
![Authentication Network Visualization](screenshots/network-explorer.png)
