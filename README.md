# logsentry-analyzer


LogSentry is a full-stack security monitoring tool that streams SSH authentication logs, automatically detects brute-force login attempts, and uploads real-time threat intelligence to a cloud database dashboard.

## System Architecture

* **Backend Engine:** A Python processor that parses system logs line-by-line using regular expressions to flag high-frequency authentication failures per unique IP address.
* **Cloud Database:** Hosted on Supabase (PostgreSQL) using optimized tables to record distinct security incidents and store persistent attacker threat profiles.
* **Frontend Dashboard:** A responsive, dark-mode single-page dashboard built with HTML5, Tailwind CSS, and the Supabase JavaScript client to visualize system statistics live.

## Installation & Setup

1. Clone the repository to your local machine:
   ```bash
   git clone [https://github.com/JuditJeby/logsentry-analyzer.git](https://github.com/JuditJeby/logsentry-analyzer.git)
   cd logsentry-analyzer
