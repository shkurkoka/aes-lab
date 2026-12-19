ITERATIONS = 310_000        
AES_KEY_BYTES = 32         
HMAC_KEY_BYTES = 32         
NONCE_BYTES_GCM = 12        
IV_BYTES_CBC = 16           
NONCE_BYTES_CTR = 16        
CHUNK_SIZE = 1024 * 1024    
MAGIC = b"ALAB"
VERSION = 1
MAX_KEY_USES = 100          
MAX_KEY_AGE_DAYS = 90       

LOG_PATH = "logs/aes.jsonl"
KEYSTORE_PATH = "keystore.json"