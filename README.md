# SQL Injection Prevention Web Application

This project is a web-based application designed to detect and prevent SQL injection (SQLi) attacks in real-time. It uses a machine learning model to analyze SQL queries and identify malicious patterns, providing a security layer for database interactions. The application is built with Flask and connects to a PostgreSQL database for user management and logging.

## 1. Features

-   **Real-time SQLi Detection**: Utilizes a pre-trained Logistic Regression model to classify queries as either safe or malicious.
-   **Attack-Type Classification**: Employs regular expressions to categorize detected SQLi attacks (e.g., Union-based, Time-based, Error-based).
-   **User Authentication**: Secure registration and login system for users.
-   **Interactive Dashboard**: After logging in, users can access a dashboard to:
    -   Validate SQL queries in real-time using a dedicated input form.
    -   View a comprehensive log of all submitted queries, including timestamps, detection status, and attack type.
-   **Request Interception**: Automatically inspects incoming `GET` and `POST` request data to block potential SQL injection attacks before they reach the application's core logic.
-   **Clean UI**: A simple and intuitive user interface for easy interaction and log analysis.

## 2. Technology Stack

-   **Backend**: Python, Flask
-   **Database**: PostgreSQL
-   **Machine Learning**: Scikit-learn, Joblib
-   **Frontend**: HTML, CSS, JavaScript

## 3. Local Setup and Installation

Follow these steps to set up and run the project on your local machine.

### Prerequisites

-   Python 3.8 or newer
-   `pip` (Python package installer)
-   A running PostgreSQL server

### Step-by-Step Guide

1.  **Clone the Repository**
    ```bash
    git clone https://github.com/mxhdiqaim/sql-injection-prevention.git
    cd sql-injection-prevention
    ```

2.  **Create and Activate a Virtual Environment**
    This isolates the project's dependencies from your system's Python environment.

    *   On macOS/Linux:
        ```bash
        python3 -m venv venv
        source venv/bin/activate
        ```
    *   On Windows:
        ```bash
        python -m venv venv
        .\venv\Scripts\activate
        ```

3.  **Install Dependencies**
    Install all the required Python packages from the `requirements.txt` file.
    ```bash
    pip install -r requirements.txt
    ```

4.  **Configure the Database**
    The application requires a connection to a PostgreSQL database.

    *   Make sure your PostgreSQL server is running.
    *   Create a new database for this project (e.g., `sqli_detector_db`).
    *   Create a file named `config.py` inside the `App/` directory.
    *   Add your database connection details to `config.py` as follows, replacing the placeholder values with your own credentials.

    **File: `App/config.py`**
    ```python
    # Secret key for session management
    SECRET_KEY = 'your-very-secret-and-unique-key'

    # PostgreSQL Database Configuration
    DATABASE_CONFIG = {
        'dbname': 'sqli_detector_db',
        'user': 'your_postgres_user',
        'password': 'your_postgres_password',
        'host': 'localhost',
        'port': '5432'
    }
    ```

5.  **Run the Application**
    Once the configuration is complete, you can start the Flask development server.
    ```bash
    python App/app.py
    ```
    The application will be available at `http://127.0.0.1:5001`.

## 4. How to Use the Application

1.  **Navigate to the Homepage**: Open your web browser and go to `http://127.0.0.1:5001`.
2.  **Register an Account**: Click on the "Register" link, fill in a username and password, and create your account.
3.  **Log In**: Use your new credentials to log in. You will be redirected to the main dashboard.
4.  **Validate a Query**:
    -   On the dashboard, find the "Live SQL Query Validator".
    -   Enter any SQL query into the text area (e.g., `SELECT * FROM users` or `' OR 1=1 --`).
    -   Click "Validate Query". The result will appear below the form, indicating if the query is safe or an SQLi attack.
5.  **View Logs**:
    -   All validated queries are automatically logged.
    -   The "Detection Logs" table on the dashboard displays the history of all checks, including the query, timestamp, and detection result.
