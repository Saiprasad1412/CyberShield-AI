from pymongo import MongoClient
from dotenv import load_dotenv
import os

load_dotenv()

client = MongoClient(os.getenv("MONGO_URI"), serverSelectionTimeoutMS=3000, connectTimeoutMS=3000)

db = client["anomaly_detection"]

users = db["users"]

# predictions = db["predictions"]