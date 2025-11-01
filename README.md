# sql-injection-prevention-app

This project implements a server connected to PostgreSQL that detects SQL injection attacks using machine learning.

Features:
- Utilizes a Logistic Regression model trained on a SQL Injection dataset, achieving 97% accuracy.
- Flask web application with real-time detection and logging of SQL injection attempts.
- Functionality to check if queries are safe and log all attempts.

## Training Your Own Model

If you want to retrain the model or train it for the first time, follow these steps:

### Prerequisites

1. Make sure you have Python 3.7+ installed
2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

### Training Process

The repository includes a `train_model.py` script that trains the machine learning model using the dataset in `Dataset/Modified_SQL_Dataset.csv`.

#### Step 1: Run the Training Script

From the project root directory, execute:

```bash
python train_model.py
```

#### Step 2: What Happens During Training

The script will:
1. Load the SQL injection dataset (30,000+ queries)
2. Convert text queries into numerical features using TF-IDF vectorization
3. Split the data into training (80%) and testing (20%) sets
4. Train a Logistic Regression model on the training data
5. Evaluate the model's accuracy on the test set
6. Save the trained model to `Models/sql_injection_model.pkl`
7. Save the vectorizer to `Models/vectorizer.pkl`

#### Step 3: Verify the Output

After training completes, you should see:
- Model accuracy printed to the console (typically ~97%)
- Two files created in the `Models/` directory:
  - `sql_injection_model.pkl` - The trained classifier
  - `vectorizer.pkl` - The text-to-numbers converter

### Using the Trained Model

The Flask application (`App/app.py`) automatically loads these model files when it starts. The `/validate` endpoint uses them to detect SQL injection attempts in real-time.

### Understanding the Training Script

The `train_model.py` script is well-commented for users new to machine learning. Each section explains:
- What the code does
- Why it's necessary
- How it fits into the overall process

This makes it easy to understand how the ML model works even without prior ML/AI experience.

## Running the Application

Once the model is trained, you can run the Flask application:

```bash
cd App
python app.py
```

The application will load the trained model and start detecting SQL injection attempts.
