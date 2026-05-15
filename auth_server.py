from flask import Flask, request, jsonify
import sqlite3, secrets
from datetime import datetime
from database import init_db, verify_user, DB_PATH

app = Flask(__name__)
# ===== ADMIN: Gửi lệnh xuống client =====

import os
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
init_db()

def get_db():
    return sqlite3.connect(DB_PATH)
@app.route('/admin/create_user', methods=['POST'])
def create_user_route():
    if request.headers.get('X-Admin-Key') != ADMIN_KEY:
        return jsonify({"error": "Unauthorized"}), 403
    
    data = request.json
    from database import create_user
    ok = create_user(data['username'], data['password'])
    return jsonify({"success": ok})
# ===== LOGIN =====
@app.route('/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username', '')
    password = data.get('password', '')
    hwid = data.get('hwid', '')
    machine_name = data.get('machine_name', 'Unknown')
    
    user = verify_user(username, password)
    
    if not user:
        return jsonify({"success": False, "message": "Sai tài khoản hoặc mật khẩu"}), 401
    
    user_id, is_active = user
    
    if not is_active:
        return jsonify({"success": False, "message": "Tài khoản đã bị khóa"}), 403
    
    conn = get_db()
    c = conn.cursor()
    
    # Kiểm tra HWID đã đăng ký chưa
    c.execute("SELECT hwid FROM sessions WHERE user_id=? AND is_active=1", (user_id,))
    existing = c.fetchone()
    
    if existing and existing[0] != hwid:
        # Máy khác đang dùng tài khoản này
        conn.close()
        return jsonify({
            "success": False,
            "message": "Tài khoản này đang được dùng trên máy khác!"
        }), 403
    
    # Tạo token mới
    token = secrets.token_hex(32)
    now = datetime.now().isoformat()
    
    # Xóa session cũ, tạo session mới
    c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    c.execute("""INSERT INTO sessions (user_id, hwid, token, machine_name, last_seen, is_active)
                 VALUES (?, ?, ?, ?, ?, 1)""",
              (user_id, hwid, token, machine_name, now))
    conn.commit()
    conn.close()
    
    return jsonify({"success": True, "token": token})

# ===== HEARTBEAT - Client gọi mỗi vài phút =====
@app.route('/heartbeat', methods=['POST'])
def heartbeat():
    data = request.json
    token = data.get('token', '')
    hwid = data.get('hwid', '')
    
    conn = get_db()
    c = conn.cursor()
    
    # Kiểm tra token + hwid khớp không
    c.execute("""SELECT s.id, s.user_id, u.is_active 
                 FROM sessions s JOIN users u ON s.user_id=u.id
                 WHERE s.token=? AND s.hwid=? AND s.is_active=1""",
              (token, hwid))
    session = c.fetchone()
    
    if not session:
        conn.close()
        return jsonify({"status": "INVALID", "command": "LOGOUT"}), 401
    
    session_id, user_id, user_active = session
    
    if not user_active:
        conn.close()
        return jsonify({"status": "LOCKED", "command": "LOCK",
                       "message": "Tài khoản bị vô hiệu hóa"})
    
    # Cập nhật last_seen
    c.execute("UPDATE sessions SET last_seen=? WHERE id=?",
              (datetime.now().isoformat(), session_id))
    
    # Lấy lệnh chưa thực thi
    c.execute("""SELECT id, command, payload FROM commands 
                 WHERE user_id=? AND executed=0 
                 ORDER BY created_at LIMIT 1""", (user_id,))
    cmd = c.fetchone()
    
    if cmd:
        c.execute("UPDATE commands SET executed=1 WHERE id=?", (cmd[0],))
        conn.commit()
        conn.close()
        return jsonify({
            "status": "OK",
            "command": cmd[1],
            "payload": cmd[2]
        })
    
    conn.commit()
    conn.close()
    return jsonify({"status": "OK", "command": "NONE"})



@app.route('/admin/command', methods=['POST'])
def send_command():
    if request.headers.get('X-Admin-Key') != ADMIN_KEY:
        return jsonify({"error": "Unauthorized"}), 403
    
    data = request.json
    username = data.get('username')
    command = data.get('command')  # LOCK, DELETE, NOTIFY
    payload = data.get('payload', '')
    
    conn = get_db()
    c = conn.cursor()
    
    c.execute("SELECT id FROM users WHERE username=?", (username,))
    user = c.fetchone()
    if not user:
        conn.close()
        return jsonify({"error": "User not found"}), 404
    
    user_id = user[0]
    
    # Nếu LOCK: vô hiệu hóa user trong DB luôn
    if command == "LOCK":
        c.execute("UPDATE users SET is_active=0 WHERE id=?", (user_id,))
    
    # Đẩy lệnh vào queue
    c.execute("INSERT INTO commands (user_id, command, payload) VALUES (?, ?, ?)",
              (user_id, command, payload))
    conn.commit()
    conn.close()
    
    return jsonify({"success": True})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)