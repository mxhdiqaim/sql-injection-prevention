import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
import joblib
import os


# Get the directory of the current script (root/App)
script_dir = os.path.dirname(os.path.abspath(__file__))
# Get the project root directory (one level up from 'App')
root_dir = os.path.join(script_dir, '..')

# 1. Define File Paths relative to the project root
DATASET_PATH = os.path.join(root_dir, 'Dataset', 'Modified_SQL_Dataset.csv')
MODELS_DIR = os.path.join(root_dir, 'Models')
MODEL_PATH = os.path.join(MODELS_DIR, 'sql_injection_model.pkl')
VECTORIZER_PATH = os.path.join(MODELS_DIR, 'vectorizer.pkl')


# 2. Ensure 'Models' Directory Exists
# Create the directory if it's not already there.
print(f"Ensuring '{MODELS_DIR}' directory exists...")
os.makedirs(MODELS_DIR, exist_ok=True)

# 3. Load the Dataset
print(f"Loading dataset from '{DATASET_PATH}'...")
try:
    data = pd.read_csv(DATASET_PATH)
except FileNotFoundError:
    print(f"Error: Dataset file not found at '{DATASET_PATH}'.")
    print("Please make sure the 'Dataset' folder and its contents are in your project's root directory.")
    exit()

# The 'Query' column contains the SQL queries (our features).
# The 'Label' column contains 0 (safe) or 1 (malicious), which is our target.
X = data['Query']
y = data['Label']

# 4. Convert Text Data to Numerical Data
# We use a TfidfVectorizer to convert the raw text of the SQL queries
# into a matrix of TF-IDF features, which the model can work with.
print("Vectorizing text data...")
vectorizer = TfidfVectorizer(min_df=2, max_df=0.8, ngram_range=(1, 2))
X_vectorized = vectorizer.fit_transform(X)

# 5. Split Data into Training and Testing Sets
# This splits our data so we can train the model on one part (80%)
# and test its performance on another part it has never seen before (20%).
X_train, X_test, y_train, y_test = train_test_split(
    X_vectorized, y, test_size=0.2, random_state=42, stratify=y
)
print("Data split into training and testing sets.")

# 6. Train the Machine Learning Model
# We are using Logistic Regression, a simple and effective model for this kind of classification.
print("Training the Logistic Regression model...")
model = LogisticRegression(random_state=42, solver='liblinear')
model.fit(X_train, y_train)
print("Model training complete.")

# 7. Evaluate the Model
# We make predictions on the test set and check the accuracy.
predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)
print(f"Model Accuracy on Test Data: {accuracy * 100:.2f}%")

# 8. Save the Model and Vectorizer
# We save both the trained model and the vectorizer.
# It's crucial to use the exact same vectorizer for future predictions.
print(f"Saving model to '{MODEL_PATH}'...")
joblib.dump(model, MODEL_PATH)

print(f"Saving vectorizer to '{VECTORIZER_PATH}'...")
joblib.dump(vectorizer, VECTORIZER_PATH)

print("\nTraining finished. Model and vectorizer have been saved successfully.")
