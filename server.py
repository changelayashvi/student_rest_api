from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import bcrypt,uuid
from db import get_connection

# token : user_id
tokens = {}

class StudentHandler(BaseHTTPRequestHandler):

    # -------- Common JSON Response --------
    def send_json_response(self, data, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    # -------- AUTH --------
    # def authenticate(self):
    #     auth_header = self.headers.get("Authorization")
    #     if not auth_header:
    #         return False

    #     if auth_header.startswith("Bearer "):
    #         token = auth_header.split(" ")[1]
    #         if token in tokens:
    #             return True
    #     return False
    def authenticate(self):

        auth_header = self.headers.get("Authorization")

        if not auth_header:
            return None
        if not auth_header.startswith("Bearer "):
            return None
        token = auth_header.split(" ")[1]
        user_id = tokens.get(token)
        if not user_id:
            return None

        return user_id
    
    def get_logged_user_id(self):
        token = self.headers.get("Authorization").split(" ")[1]
        return tokens.get(token)
    def validate_student(self, data):
        errors = {}

        name = data.get("name")
        age = data.get("age")
        course = data.get("course")

        # Name validation
        if not name or not isinstance(name, str) or not name.strip():
            errors["name"] = "Name is required and must be a valid string"
        elif len(name.strip()) < 3:
            errors["name"] = "Name must be at least 3 characters"

        # Age validation
        if age is None:
            errors["age"] = "Age is required"
        elif not isinstance(age, int):
            errors["age"] = "Age must be a number"
        elif age <= 0 or age > 120:
            errors["age"] = "Age must be between 1 and 120"

        # Course validation
        if not course or not isinstance(course, str) or not course.strip():
            errors["course"] = "Course is required"
        elif len(course.strip()) < 3:
            errors["course"] = "Course must be at least 3 characters"

        return errors
    # -------- GET --------
    def do_GET(self):

        if self.path.startswith("/students"):

            # authenticate only once
            user_id = self.authenticate()
            if not user_id:
                self.send_json_response({"message": "Unauthorized"}, 401)
                return

            conn = get_connection()
            cur = conn.cursor()

            # ---- GET ALL ----
            if self.path == "/students":

                cur.execute("""
                    SELECT id, name, age, course, created_by, created_at
                    FROM students
                    WHERE created_by = %s
                    ORDER BY id
                """, (user_id,))

                rows = cur.fetchall()

                students = [
                    {
                        "id": r[0],
                        "name": r[1],
                        "age": r[2],
                        "course": r[3],
                        "created_by": r[4],
                        "created_at": str(r[5])
                    }
                    for r in rows
                ]

                self.send_json_response({
                    "user_id": user_id,
                    "students": students
                })

            # ---- GET BY ID (SECURED) ----
            elif self.path.startswith("/students/"):

                student_id = int(self.path.split("/")[-1])

                cur.execute("""
                    SELECT id, name, age, course, created_by, created_at
                    FROM students
                    WHERE id=%s AND created_by=%s
                """, (student_id, user_id))

                row = cur.fetchone()

                if row:
                    student = {
                        "id": row[0],
                        "name": row[1],
                        "age": row[2],
                        "course": row[3],
                        "created_by": row[4],
                        "created_at": str(row[5])
                    }
                    self.send_json_response(student)
                else:
                    self.send_json_response(
                        {"message": "Student not found or unauthorized"}, 404
                    )

            cur.close()
            conn.close()

    # -------- POST --------
    def do_POST(self):

        # -------- REGISTER --------
        if self.path == "/register":
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            new_user = json.loads(post_data)

            username = new_user.get("username")
            password = new_user.get("password")

            if not username or len(username.strip()) < 3:
                self.send_json_response(
                    {"message": "Username must be at least 3 characters"}, 400
                )
                return

            if not password or len(password) < 6:
                self.send_json_response(
                    {"message": "Password must be at least 6 characters"}, 400
                )
                return

            username = username.strip()

            conn = get_connection()
            cur = conn.cursor()

            # Case-insensitive uniqueness check
            cur.execute(
                "SELECT id FROM users WHERE LOWER(username)=LOWER(%s)",
                (username,)
            )

            if cur.fetchone():
                self.send_json_response(
                    {"message": "Username already exists"}, 400
                )
                cur.close()
                conn.close()
                return
            hashed_password = bcrypt.hashpw(
                password.encode('utf-8'),
                bcrypt.gensalt()
            )
            cur.execute("""
                INSERT INTO users (username, password)
                VALUES (%s, %s)
            """, (username, hashed_password.decode('utf-8')))

            conn.commit()

            cur.close()
            conn.close()

            self.send_json_response({"message": "User registered successfully"}, 201)

        # -------- LOGIN --------
        elif self.path == "/login":

            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            login_data = json.loads(post_data)

            username = login_data.get("username")
            password = login_data.get("password")

            if not username or not password:
                self.send_json_response(
                    {"message": "Username and password required"}, 400
                )
                return

            conn = get_connection()
            cur = conn.cursor()

            # Get stored hashed password
            cur.execute("""
                SELECT id, password FROM users
                WHERE LOWER(username)=LOWER(%s)
            """, (username.strip(),))

            user = cur.fetchone()

            cur.close()
            conn.close()

            if not user:
                self.send_json_response(
                    {"message": "Invalid credentials"}, 401
                )
                return

            user_id, stored_password = user

            # Check password using bcrypt
            if not bcrypt.checkpw(
                password.encode('utf-8'),
                stored_password.encode('utf-8')
            ):
                self.send_json_response(
                    {"message": "Invalid credentials"}, 401
                )
                return

            # Generate secure random token
            token = str(uuid.uuid4())
            tokens[token] = user_id

            self.send_json_response({"token": token})
            return

        # -------- ADD STUDENT --------
        elif self.path == "/students":
            user_id = self.get_logged_user_id()
            if not self.authenticate():
                self.send_json_response({"message": "Unauthorized"}, 401)
                return
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            new_student = json.loads(post_data)

            name = new_student.get("name")
            age = new_student.get("age")
            course = new_student.get("course")

            errors = self.validate_student(new_student)
            if errors:
                self.send_json_response(errors, 400)
                return

            # if not name or age is None or not course:
            #     self.send_json_response(
            #         {"message": "Name, age and course required"}, 400
            #     )
            #     return

            conn = get_connection()
            cur = conn.cursor()

            cur.execute("""
                INSERT INTO students (name, age, course, created_by)
                VALUES (%s, %s, %s, %s)
                RETURNING id, created_at
            """, (name, age, course, user_id))

            result = cur.fetchone()
            student_id = result[0]
            created_at = result[1]

            conn.commit()
            cur.close()
            conn.close()

            self.send_json_response({
                "id": student_id,
                "name": name,
                "age": age,
                "course": course,
                "created_by": user_id,
                "created_at": str(created_at)
            }, 201)

        else:
            self.send_json_response({"message": "Route not found"}, 404)

    # -------- PUT --------
    def do_PUT(self):

        if self.path.startswith("/students/"):

            user_id = self.authenticate()
            if not user_id:
                self.send_json_response({"message": "Unauthorized"}, 401)
                return

            student_id = int(self.path.split("/")[-1])

            content_length = int(self.headers['Content-Length'])
            put_data = self.rfile.read(content_length)
            updated_data = json.loads(put_data)

            errors = self.validate_student(updated_data)
            if errors:
                self.send_json_response({"errors": errors}, 400)
                return
            
            name = updated_data.get("name")
            age = updated_data.get("age")
            course = updated_data.get("course")

            conn = get_connection()
            cur = conn.cursor()

            cur.execute("""
                UPDATE students
                SET name=%s, age=%s, course=%s
                WHERE id=%s AND created_by=%s
                RETURNING id
            """, (name, age, course, student_id, user_id))

            updated = cur.fetchone()

            if not updated:
                self.send_json_response(
                    {"message": "Student not found or unauthorized"}, 404
                )
                cur.close()
                conn.close()
                return

            conn.commit()
            cur.close()
            conn.close()

            self.send_json_response({"message": "Student updated successfully"})

    # -------- DELETE --------
    def do_DELETE(self):

        if self.path.startswith("/students/"):

            # Authenticate
            user_id = self.authenticate()
            if not user_id:
                self.send_json_response({"message": "Unauthorized"}, 401)
                return

            student_id = int(self.path.split("/")[-1])

            conn = get_connection()
            cur = conn.cursor()

            # Secure delete (check created_by)
            cur.execute("""
                DELETE FROM students
                WHERE id=%s AND created_by=%s
                RETURNING id
            """, (student_id, user_id))

            deleted = cur.fetchone()

            if not deleted:
                self.send_json_response(
                    {"message": "Student not found or unauthorized"}, 404
                )
                cur.close()
                conn.close()
                return

            conn.commit()
            cur.close()
            conn.close()

            self.send_json_response({"message": "Student deleted successfully"})


# -------- RUN SERVER --------
server = HTTPServer(("localhost", 5000), StudentHandler)
print("Server running at http://localhost:5000")
server.serve_forever()