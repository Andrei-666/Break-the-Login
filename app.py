from flask import Flask, request, session,redirect,url_for,render_template,jsonify
from database import init_db,get_db,log_action
import os
import time

app=Flask(__name__)

#configurare sesiune si cookie uri
app.secret_key="secret123"
app.config['SESSION_COOKIE_HTTPONLY']=False
app.config['SESSION_COOKIE_SECURE']=False
app.config['SESSION_COOKIE_SAMESITE']=None
app.config['PERMANENT_SESSION_LIFETIME']=86400*30


#definim toate requesturile
#request pentru inregistrare
@app.route('/register',methods=['GET','POST'])
def register():
    #daca este request post, atunci luam datele din formular si le trimitem catre db
    #daca este de get, afisam html ul
    if request.method=='POST':
        #luam datele din formular si le salvam in baza de date apoi facem un log si redirect catre login
        email=request.form['email']
        password=request.form['password']
        db=get_db()
        
        #verificam daca emailul exista deja in baza de date
        existing=db.execute('SELECT id FROM users WHERE email = ?',(email,)).fetchone()

        if existing:
            db.close()
            return render_template('register.html',error="email-ul a fost folosit deja")
        
        db.execute(
            'INSERT INTO users (email,password_hash,role) VALUES (?,?,?)',(email,password,'USER')
    
        )

        db.commit()
        log_action(None,'REGISTER','auth',None,request.remote_addr)
        db.close()
        return redirect(url_for('login'))
    
    return render_template('register.html')
#request pentru login
@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        email=request.form['email']
        password=request.form['password']
        db=get_db()
        
        user=db.execute('SELECT * FROM users WHERE email = ?',(email,)).fetchone()

        #verificam daca emailul exista in baza de date
        if not user:
            db.close()
            return render_template('login.html',error="numele de utilizator nu exista")
        
        if user['password_hash']!=password:
            db.close()
            return render_template('login.html',error="parola incorecta")

        #daca totul e in regula, salvam sesiunea si facem log apoi redirect catre dashboard
        session.permanent=True
        session['user_id']=user['id']
        session['email']=user['email']
        session['role']=user['role']

        log_action(user['id'],'LOGIN','auth',None,request.remote_addr)
        db.close()
        return redirect(url_for('dashboard'))
    
    return render_template('login.html')



#request pentru dashboard, unde se vor face actiuni de catre useri
@app.route('/dashboard')
def dashboard():
    #verificam daca userul este logat, daca nu, redirect catre login
    if 'user_id' not in session:
        return redirect(url_for('login'))
    db=get_db()
    user_id=session['user_id']
    role=session.get('role')

    #la manageri afisam toate tichetele, iar la useri doar tichetele lor
    if role=='MANAGER':
        tickets=db.execute('SELECT * FROM tickets').fetchall()
    else:
        tickets=db.execute('SELECT * FROM tickets WHERE owner_id=?',(user_id,)).fetchall()

    db.close()
    #afisam dashboard ul cu tichetele corespunzatoare si detaliile userului
    return render_template('dashboard.html', email=session['email'],role=role,tickets=tickets)


#requestul pt logout
@app.route('/logout')
def logout():
    #salvam un log apoi stergem sesiunea si facem un redirect catre login
    user_id=session.get('user_id')
    log_action(user_id,'LOGOUT','auth',None,request.remote_addr)
    session.clear()
    return redirect(url_for('login'))

#request pt forgot password
@app.route('/forgot-password',methods=['GET','POST'])
def forgot_password():
    if request.method=='POST':
        #luam detaliile userului, si daca exista in baza de date generam un token de resetrare a parolei
        #apoi actualizam parola cu tokenul si dam utiliztorului tokenul
        email=request.form['email']
        db=get_db()
        user=db.execute('SELECT id FROM users WHERE email = ?',(email,)).fetchone()

        if not user:
            db.close()
            return render_template('forgot-password.html',error="numele de utilizator nu exista")
        # 4.6 tokenul este predictibil fiind doar o valoare de timp, deci un atacator poate ghici tokenul prin brute force sau poate genera un token valid 
        reset_token=str(int(time.time()))
        db.execute('UPDATE users SET reset_token=?, reset_token_created_at=? WHERE email=?',(reset_token,int(time.time()),email))
        db.commit()

        db.close()
        return render_template('forgot-password.html',token=reset_token,message="token de resetare a parolei generat:"+reset_token)
    
    return render_template('forgot-password.html')


#request pentru reset password
@app.route('/reset-password',methods=['GET','POST'])
def reset_password():
    if request.method=='POST':
        #luam tokenul si noua parola din formular apoi verificam daca tokenul corespunde unui cont din db
        #daca nu, afisam un mesaj de eroare
        #daca da, actualizam parola
        token=request.form['token']
        new_password=request.form['new_password']
        db=get_db()

        #4.6 nu verificam daca tokenul este valabil, si nu il invalidam dupa
        user=db.execute('SELECT * FROM users WHERE reset_token = ?',(token,)).fetchone()

        if not user:
            db.close()
            return render_template('reset-password.html',error="token invalid")
        
        db.execute('UPDATE users SET password_hash=? WHERE id=?',(new_password,user['id']))
        db.commit()
        db.close()

        log_action(user['id'],'RESET_PASSWORD','auth',None,request.remote_addr)
        return redirect(url_for('login'))
    
    return render_template('reset-password.html')

#request pt creare de ticket
@app.route('/ticket/create',methods=['GET','POST'])
def create_ticket():
    #daca nu este logat, redirect la login
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    
    if request.method=='POST':
        #tragem datele din formular
        #cream un ticket cu owner userul care este logat
        #facem log si redirect
        title=request.form['title']
        description=request.form['description']
        severity=request.form['severity']

        db=get_db()
        db.execute('INSERT INTO tickets(title,description,severity,owner_id) VALUES (?,?,?,?)',(title,description,severity,session['user_id']))
        db.commit()
        db.close()


        log_action(session['user_id'],'CREATE_TICKET','ticket',None,request.remote_addr)
        
        return redirect(url_for('dashboard'))
    
    return render_template('create_ticket.html')

if __name__=="__main__":
    init_db()
    app.run(debug=True,host='0.0.0.0',port=5000)







        