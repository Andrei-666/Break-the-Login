import bcrypt
from flask import Flask, request, session,redirect,url_for,render_template,jsonify
from database import init_db,get_db,log_action
import os
import time
import secrets
from dotenv import load_dotenv
load_dotenv()

app=Flask(__name__)

#V1 configurare sesiune si cookie uri
# app.secret_key="secret123"
# app.config['SESSION_COOKIE_HTTPONLY']=False
# app.config['SESSION_COOKIE_SECURE']=False
# app.config['SESSION_COOKIE_SAMESITE']=None
# app.config['PERMANENT_SESSION_LIFETIME']=86400*30


#V2
#folosim o cheie de sesiune generata cu secrets.py ca sa semnam criptografic cookie ul
app.secret_key=os.getenv('secret_key')

#setam httponly ca sa nu dam acces codului javascript rau intentionat la cookieurile noastre, astfel prevenim furtul sesiunii prin XSS
app.config['SESSION_COOKIE_HTTPONLY']=True

#cookie-ul se trimite doar prin https, prevenind astfel atacuri de tip sniffing
app.config['SESSION_COOKIE_SECURE']=True

#cookie ul nu este trimis din alte site uri, prevenind astfel atacuri de tip CSRF
app.config['SESSION_COOKIE_SAMESITE']='Lax'

#sesiunea expira dupa 15 minute de inactivitate pentru a scadea riscul ca atacatorii sa realizeze atacuri cat timp utilizatorul este logat
app.config['PERMANENT_SESSION_LIFETIME']=900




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

        #V2 4.1 verificam complexitatea parolei pentru a nu permite parole slabe
        #folosim cerinte standard: minim 8 caractere, o litera mare, o cifra si un caracter special
        if len(password)<8:
            return render_template('register.html',error="parola trebuie sa aiba cel putin 8 caractere")
        
        if not any(c.isupper() for c in password):
            return render_template('register.html',error="parola trebuie sa contina cel putin o litera mare")
        
        if not any(c.isdigit() for c in password):
            return render_template('register.html',error="parola trebuie sa contina cel putin o cifra")
        
        if not any(c in "!@#$%^&*()-+" for c in password):
            return render_template('register.html',error="parola trebuie sa contina cel putin un caracter special")

        db=get_db()
        
        #verificam daca emailul exista deja in baza de date
        existing=db.execute('SELECT id FROM users WHERE email = ?',(email,)).fetchone()

        if existing:
            db.close()
            #vom simula si o criptare a parolei ca sa avem timp uniform si in cazul in care mailul este valid dar si in cazul in care acesta este folosit deja
            password_hash=bcrypt.hashpw(password.encode('utf-8'),bcrypt.gensalt())
            log_action(None,'FAILED_REGISTER_EXISTING_MAIL','auth',None,request.remote_addr)
            return render_template('login.html',message="daca ati introdus un email valid, veti primi un mail de confirmare")
        


        #V1: parola salvata in clar
        # db.execute(
        #     'INSERT INTO users (email,password_hash,role) VALUES (?,?,?)',(email,password,'USER')
    
        # )

        #V2: parola hashuita cu bcrypt
        password_hash=bcrypt.hashpw(password.encode('utf-8'),bcrypt.gensalt())
        cursor=db.execute('INSERT INTO users (email,password_hash,role) VALUES (?,?,?)',(email,password_hash.decode('utf-8'),'USER'))

        new_user_id=cursor.lastrowid
        db.commit()

        log_action(new_user_id,'REGISTER','auth',None,request.remote_addr)
        db.close()
        return render_template('login.html',message="daca ati introdus un email valid, veti primi un mail de confirmare")
    
    return render_template('register.html')
#request pentru login
@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        email=request.form['email']
        password=request.form['password']
        db=get_db()
        
        
        user=db.execute('SELECT * FROM users WHERE email = ?',(email,)).fetchone()

    
            

        #V1: verificam daca emailul exista in baza de date
        # if not user:
        #     db.close()
        #     return render_template('login.html',error="numele de utilizator nu exista")

        #V2 4.4: pentru a evita user enumeration, vom afisa un mesaj generic
        #iar pentru a ne asigura ca nu oferim informatii suplimentare, vom simula si o verificare a parolei pentru a face match timpului de raspuns pe care
        #l-am avea daca am verifica parola
        if not user:
            bcrypt.checkpw(b"dummy_password", b"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy");
            db.close()
            return render_template('login.html',error="credentiale incorecte")
        


        #V2 4.3 rate limiter
        if user:
            #daca contul este blocat, userul nu se mai poate conecta pana la deblocarea acestuia
            if user['locked']==1:
                #logam incercarea de conectare pe un cont blocat
                log_action(user['id'],'LOGIN_ATTEMPT_ON_LOCKED_ACCOUNT','auth',email,request.remote_addr)
                db.close()
                
                # return render_template('login.html',error="contul a fost blocat din cauza a prea multe incercari nereusite. va rugam incercati mai tarziu sau verificati conectarea pe linkul trimis pe mail")
                return render_template('login.html',error="credentiale incorecte")


        #V1: verificare parola in clar plus mesaj specific de eroare
        #4.2 +4.4
        # if user['password_hash']!=password:
        #     db.close()
        #     return render_template('login.html',error="parola incorecta")

        #V2:verificare parola hashuita cu bcrypt plus mesaj generic de eroare
        #4.2+ 4.4
        if not bcrypt.checkpw(password.encode('utf-8'),user['password_hash'].encode('utf-8')):
            #logan incercarea de logare esuata din cauza parolei gresite
            log_action(user['id'],'FAILED_LOGIN_ATTEMPT','auth',email,request.remote_addr)
            #de fiecare data cand parola introdusa este gresita crestem contorul de incercari esuate, urmand ca la 5 incercari esuate sa blocam contul
            failed=user['failed_attempts']+1
            if failed>=5:
                #logam blocarea contului
                log_action(user['id'],'ACCOUNT_LOCKED','auth',email,request.remote_addr)
                db.execute('UPDATE users SET failed_attempts=?,locked=1 WHERE id=?',(failed,user['id']))
            else:
                db.execute('UPDATE users SET failed_attempts=? WHERE id=?',(failed,user['id']))
            db.commit()
            db.close()
            return render_template('login.html',error="credentiale incorecte")

        #daca userul a reusit sa se conecteze resetam parametri si flagul locked
        db.execute('UPDATE users SET failed_attempts=0,locked=0 WHERE id=?',(user['id'],))
        db.commit()

        #V2 4.5
        #curatam orice sesiune veche inainte de a crea una noua la autentificare
        session.clear()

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

    search_query=request.args.get('q','')

    #la manageri afisam toate tichetele, iar la useri doar tichetele lor
    if role=='MANAGER':
        if search_query:
            tickets=db.execute('SELECT * FROM tickets WHERE title LIKE ?',('%'+search_query +'%',)).fetchall()
        else:
            tickets=db.execute('SELECT * FROM tickets').fetchall()
    else:
        if search_query:
            tickets=db.execute('SELECT * FROM tickets WHERE owner_id=? AND title LIKE ?',('%'+search_query +'%',)).fetchall()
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
    #3.3 la logout stergem sesiunea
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


        
        # if not user:
        #     db.close()
        #     return render_template('forgot-password.html',error="numele de utilizator nu exista")

        #V2 4.4 pentru a preveni user enumeration vom afisa un mesaj generic indiferent daca emailul este in baza de date sau nu 
        if not user:
            db.close()
            return render_template('forgot-password.html',message="daca ati introdus un email valid, veti primi mail cu link-ul de resetare")

        # 4.6 tokenul este predictibil fiind doar o valoare de timp, deci un atacator poate ghici tokenul prin brute force sau poate genera un token valid 
        # reset_token=str(int(time.time()))
    
        #V2 4.6 token criptografic generat random
        reset_token=secrets.token_urlsafe(32)


        db.execute('UPDATE users SET reset_token=?, reset_token_created_at=? WHERE email=?',(reset_token,int(time.time()),email))
        db.commit()

        db.close()
        print(f"token pentru resetarea parolei pentru {email}: {reset_token}")
        return render_template('forgot-password.html',message="daca ati introdus un email valid, veti primi un mail de confirmare")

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
        #cautam userul in db dupa tokenul generat anterior
        user=db.execute('SELECT * FROM users WHERE reset_token = ?',(token,)).fetchone()

        if not user:
            db.close()
            return render_template('reset-password.html',error="token invalid")
        
        #V2 verificam daca tokenul este mai vechi de 15 minute
        #in cazul in care tokenul este mai vechi de 15 minute nu permitem resetarea parolei
        ora_curenta=int(time.time())
        if ora_curenta-user['reset_token_created_at']>900:
            #inchidem conexiunea cu baza de date
            db.close()
            return render_template('reset-password.html',error="tokenul a expirat. generati un nou token pentru a putea reseta parola")

        #V2: hashuim noua parola inainte de a o salva in baza de date
        #V2: tot aici invalidam si tokenul
        new_password_hash=bcrypt.hashpw(new_password.encode('utf-8'),bcrypt.gensalt())
        db.execute('UPDATE users SET password_hash=?, reset_token=NULL,reset_token_created_at=NULL,failed_attempts=0,locked=0 WHERE id=?',(new_password_hash.decode('utf-8'),user['id']))
        db.commit()
        log_action(user['id'],'RESET_PASSWORD','auth',None,request.remote_addr)
        db.close()

        return redirect(url_for('login'))
    
    return render_template('reset-password.html')

#request pt creare de tichet
@app.route('/ticket/create',methods=['GET','POST'])
def create_ticket():
    #daca nu este logat, redirect la login
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    
    if request.method=='POST':
        #tragem datele din formular
        #cream un tichet cu owner userul care este logat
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


#request pt vizualizarea unui tichet
@app.route('/ticket/<int:ticket_id>',methods=['GET','POST'])
def view_ticket(ticket_id):
    #daca nu este logat, redirect la login
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    #cautam tichetul in baza de date
    db=get_db()
    ticket=db.execute('SELECT * FROM tickets WHERE id=?',(ticket_id,)).fetchone()

    #daca tichetul cautat nu exista inchidem conexiunea cu baza de date si afisam eroare
    if not ticket:
        db.close()
        return render_template('view-ticket.html',error="Tichetul nu exista")

    #V2 am adaugat o verificare a rolului sau a faptului ca userul care vrea sa acceseze tichetul este ownerul sau
    if session.get('role')!='MANAGER' and ticket['owner_id']!=session['user_id']:
        #logam actiunea
        log_action(session['user_id'],'UNAUTHORIZED_TICKET_ACCESS','ticket',ticket_id,request.remote_addr)
        #inchidem conexiunea cu bd si afisam eroare
        db.close()
        return render_template('view-ticket.html',error="acces interzis")

    db.close()

    return render_template('view-ticket.html',ticket=ticket)

#request pt editarea unui tichet
@app.route('/ticket/edit/<int:ticket_id>',methods=['GET','POST'])
def edit_ticket(ticket_id):
    #daca nu este logat, redirect la login
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    #cautam tichetul in baza de date
    db=get_db()
    ticket=db.execute('SELECT * FROM tickets WHERE id=?',(ticket_id,)).fetchone()

    #daca tichetul cautat nu exista inchidem conexiunea cu baza de date si afisam eroare
    if not ticket:
        db.close()
        return render_template('view-ticket.html',error="Tichetul nu exista")

    #V2 am adaugat o verificare a rolului sau a faptului ca userul care vrea sa acceseze tichetul este ownerul sau
    if session.get('role')!='MANAGER' and ticket['owner_id']!=session['user_id']:
        #logam actiunea
        log_action(session['user_id'],'UNAUTHORIZED_TICKET_ACCESS','ticket',ticket_id,request.remote_addr)
        #inchidem conexiunea cu bd si afisam eroare
        db.close()
        return render_template('view-ticket.html',error="acces interzis")

    #facem update pe ticketul pe care l am gasit cu datele din formular
    if request.method=='POST':
        title = request.form['title']
        description = request.form['description']
        severity = request.form['severity']
        status = request.form['status']
        
        db.execute('UPDATE tickets SET title=?,description=?,severity=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(title,description,severity,status,ticket_id))
        db.commit()
        log_action(session['user_id'],'EDIT_TICKET','ticket',ticket_id,request.remote_addr)
        db.close()
        return redirect(url_for('dashboard'))
    

    db.close()

    return render_template('edit-ticket.html',ticket=ticket)



#request pt stergerea unui tichet
@app.route('/ticket/delete/<int:ticket_id>',methods=['POST'])
def delete_ticket(ticket_id):
    #daca nu este logat, redirect la login
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    #cautam tichetul in baza de date
    db=get_db()
    ticket=db.execute('SELECT * FROM tickets WHERE id=?',(ticket_id,)).fetchone()

    #daca tichetul cautat nu exista inchidem conexiunea cu baza de date si afisam eroare
    if not ticket:
        db.close()
        return render_template('view-ticket.html',error="Tichetul nu exista")

    #V2 am adaugat o verificare a rolului sau a faptului ca userul care vrea sa acceseze tichetul este ownerul sau
    if session.get('role')!='MANAGER' and ticket['owner_id']!=session['user_id']:
        #logam actiunea
        log_action(session['user_id'],'UNAUTHORIZED_TICKET_ACCESS','ticket',ticket_id,request.remote_addr)
        #inchidem conexiunea cu bd si afisam eroare
        db.close()
        return render_template('view-ticket.html',error="acces interzis")

    #facem delete pe tichetul gasit
    db.execute('DELETE FROM tickets WHERE id=?',(ticket_id,))
    db.commit()
    log_action(session['user_id'],'DELETE_TICKET','ticket',ticket_id,request.remote_addr)
    db.close()

    return redirect(url_for('dashboard'))





if __name__=="__main__":
    init_db()
    #V1
    # app.run(debug=True,host='0.0.0.0',port=5000)

    #V2
    #dezactivam debug mode si folosim ssl_context='adhoc' pentru a rula pe https
    app.run(debug=False,host='0.0.0.0',port=5000,ssl_context='adhoc')






        