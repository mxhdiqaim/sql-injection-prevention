import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
import os

print("Starting model training process...")

# --- 1. Load the Dataset ---
# We read the CSV file which contains examples of safe and malicious queries.
print("Loading dataset...")
dataset_path = os.path.join('Dataset', 'Modified_SQL_Dataset.csv')
data = pd.read_csv(dataset_path)

# The 'Query' column has the SQL queries (our features).
# The 'Label' column has a 1 for malicious and 0 for safe (our target).
X = data['Query']
y = data['Label']
print(f"Dataset loaded with {len(data)} samples.")


# --- 2. Convert Text to Numbers (Vectorization) ---
# Machine learning models only understand numbers, not text.
# TfidfVectorizer converts the text queries into a numerical format.
print("Vectorizing text data...")
vectorizer = TfidfVectorizer(min_df=2, max_df=0.8, ngram_range=(1, 2))
X_vectorized = vectorizer.fit_transform(X)


# --- 3. Split Data for Training and Testing ---
# We use 80% of the data to train the model and 20% to test its performance.
print("Splitting data into training and testing sets...")
X_train, X_test, y_train, y_test = train_test_split(X_vectorized, y, test_size=0.2, random_state=42)


# --- 4. Train the Machine Learning Model ---
# We use a Logistic Regression model, which is good for this kind of classification.
# The .fit() method is where the model "learns" from the data.
print("Training the Logistic Regression model...")
model = LogisticRegression(random_state=42, solver='liblinear')
model.fit(X_train, y_train)
print("Model training complete.")


# --- 5. Test the Model's Performance (Optional but good practice) ---
print("Evaluating model performance...")
predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)
print(f"Model Accuracy: {accuracy * 100:.2f}%")


# --- 6. Save the Model and Vectorizer ---
# We save the trained model and the vectorizer to files.
# Your Flask app (app.py) will load these files to make predictions.
print("Saving the model and vectorizer...")
models_dir = 'Models'
if not os.path.exists(models_dir):
    os.makedirs(models_dir)

joblib.dump(model, os.path.join(models_dir, 'sql_injection_model.pkl'))
joblib.dump(vectorizer, os.path.join(models_dir, 'vectorizer.pkl'))

print("Training process finished successfully!")
print(f"Model saved to '{os.path.join(models_dir, 'sql_injection_model.pkl')}'")
print(f"Vectorizer saved to '{os.path.join(models_dir, 'vectorizer.pkl')}'")
