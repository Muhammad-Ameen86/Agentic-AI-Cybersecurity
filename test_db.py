import os
from dotenv import load_dotenv
from pymongo import MongoClient
from urllib.parse import quote_plus, unquote

# Load environment variables from .env
load_dotenv()

def sanitize_mongo_uri(uri: str) -> str:
    if not uri:
        return uri
    if "<db_password>" in uri or "YOUR_PASSWORD" in uri:
        print("\n" + "="*70)
        print("🚨 MONGO_URI uses default placeholder '<db_password>'.")
        print("Please edit your .env file and replace it with your actual MongoDB Atlas password.")
        print("="*70 + "\n")
        return uri
    try:
        if "://" in uri:
            scheme, rest = uri.split("://", 1)
            if "@" in rest:
                auth_part, host_part = rest.rsplit("@", 1)
                if ":" in auth_part:
                    username, password = auth_part.split(":", 1)
                    username_enc = quote_plus(unquote(username))
                    password_enc = quote_plus(unquote(password))
                    if username != username_enc or password != password_enc:
                        print("ℹ️  Automatically URL-encoded special characters in MongoDB credentials.")
                    return f"{scheme}://{username_enc}:{password_enc}@{host_part}"
    except Exception as e:
        print(f"❌ Failed to sanitize MONGO_URI: {e}")
    return uri

# Get Mongo URI from environment
raw_uri = os.getenv("MONGO_URI") or os.getenv("MONGODB_URI")

if not raw_uri:
    print("❌ MONGO_URI not found in environment. Please check your .env file.")
    exit()

MONGO_URI = sanitize_mongo_uri(raw_uri)

try:
    print(f"⏳ Attempting to connect to MongoDB Atlas...")
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    db = client.get_database("The_Sentinel")

    # Test connection
    client.admin.command("ping")

    print("\n✅ MongoDB Atlas connected successfully!")

except Exception as e:
    error_str = str(e).lower()
    print("\n" + "="*70)
    print("❌ MongoDB Connection Failed")
    print(f"Error: {e}")
    
    if "timeout" in error_str or "serverselectiontimeouterror" in error_str:
        print("\n💡 TROUBLESHOOTING: IP Whitelist")
        print("   MongoDB Atlas blocks unknown IPs by default. You must allow your IP.")
        print("   1. Go to MongoDB Atlas > Network Access")
        print("   2. Add IP Address > Allow Access From Anywhere (0.0.0.0/0)")
    elif "auth" in error_str or "authentication failed" in error_str:
        print("\n💡 TROUBLESHOOTING: Bad Credentials")
        print("   Your username or password in MONGO_URI is incorrect.")
        print("   Check your .env file and ensure the password is correct.")
        
    print("="*70 + "\n")