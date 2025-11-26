# Vuln-Scout

Vuln-Scout is a reconnaissance tool that collects subdomains, URLs, and IP addresses for a target domain.

## Installation

1.  **Install Dependencies**:
    ```bash
    pip install -r requirements.txt
    ```
    *(Note: If you are on Kali Linux, you might need to use a virtual environment)*
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    ```

2.  **Configuration**:
    - Ensure `.env` file exists and has the correct settings (PORT=5000).

## Usage

You need to run the server and the client separately.

### Option 1: One-Click Run (Recommended)
You can use the helper script to run both at once:
```bash
./run.sh
```

### Option 2: Manual Run
If you prefer to run them separately:

#### 1. Start the Server
Open a terminal and run:
```bash
python3 app.py
```
This will start the backend API server on `http://127.0.0.1:5000`.

### 2. Run the CLI Client
Open a **new** terminal window (keep the server running) and run:
```bash
python3 cli.py
```

### 3. Interaction
1.  The CLI will ask if you want to execute: enter `y`.
2.  It will warn you about legal responsibility.
3.  Enter the target domain (e.g., `example.com`).
4.  The tool will scan for subdomains, URLs, and IPs.
5.  Results (count and list of IPs) will be displayed.

## Data Output
Collected data is saved in the `data/` directory:
- `data/collector/`: Database files.
- `data/url/`: Collected URLs.
- `data/db/ips/`: Resolved IP addresses.
