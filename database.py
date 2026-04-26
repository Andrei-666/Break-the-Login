import os
import sqlite3

DB_PATH=os.path.join(os.path.dirname(__file__),'authx.db')

def get_db():
    conn=sqlite3.connect(DB_PATH)
    conn.row_factory=sqlite3.Row
    return conn

def init_db():
    conn=get_db()
    schema_path=os.path.join(os.path.dirname(__file__),'schema.sql')
    with open(schema_path,'r') as f:
        conn.executescript(f.read())
    

    conn.commit()
    conn.close()
    print("db a fost creata")

def log_action(user_id,action,resource=None,resource_id=None,ip_address=None):
    conn=get_db()
    conn.execute('''
        INSERT INTO audit_logs(user_id,action,resource,resource_id,ip_address) VALUES (?,?,?,?,?)
''',(user_id,action,resource,str(resource_id)if resource_id else None,ip_address) )
    conn.commit()
    conn.close()

if __name__=="__main__":
    init_db()
    
    


 

