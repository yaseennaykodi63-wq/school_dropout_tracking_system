
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const path = require("path");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);
const PORT = Number(process.env.PORT) || 3000;

const db = new Database(path.join(__dirname, "school.db"));

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

// ================= MIDDLEWARE =================

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));

app.use(session({
    name: "school.sid",
    secret: process.env.SESSION_SECRET || "development-secret-change-before-deployment",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        maxAge: 4 * 60 * 60 * 1000
    }
}));

// ================= DATABASE TABLES =================

db.exec(`
    CREATE TABLE IF NOT EXISTS teachers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS students (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        usn TEXT UNIQUE NOT NULL,
        class_name TEXT NOT NULL,
        phone TEXT,
        parent_phone TEXT
    );

    CREATE TABLE IF NOT EXISTS attendance (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        attendance_date TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('Present','Absent')),
        UNIQUE(student_id, attendance_date),
        FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS followups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        followup_date TEXT NOT NULL,
        next_date TEXT,
        contact_type TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT DEFAULT 'Pending',
        FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
    );
`);

// ================= AUTHENTICATION =================

function requireTeacher(req, res, next) {
    if (!req.session.teacher) {
        return res.status(401).json({
            success: false,
            message: "Please login first."
        });
    }

    next();
}

// ================= PASSWORD VALIDATION =================

function validNewPassword(password) {
    return typeof password === "string" &&
        password.length >= 8 &&
        password.length <= 100;
}

function recoveryCodeMatches(inputCode) {
    const savedCode = process.env.PASSWORD_RECOVERY_CODE;

    if (!savedCode || typeof inputCode !== "string") {
        return false;
    }

    const inputBuffer = Buffer.from(inputCode);
    const savedBuffer = Buffer.from(savedCode);

    if (inputBuffer.length !== savedBuffer.length) {
        return false;
    }

    return crypto.timingSafeEqual(inputBuffer, savedBuffer);
}

// Basic protection against repeated password recovery attempts.
const recoveryAttempts = new Map();

function checkRecoveryLimit(req, res, next) {
    const key = req.ip;
    const now = Date.now();
    const limit = recoveryAttempts.get(key);

    if (limit && now < limit.blockedUntil) {
        return res.status(429).json({
            success: false,
            message: "Too many attempts. Please try again after 15 minutes."
        });
    }

    if (limit && now >= limit.windowStart + 15 * 60 * 1000) {
        recoveryAttempts.delete(key);
    }

    req.recoveryAttemptKey = key;
    next();
}

function recordRecoveryFailure(key) {
    const now = Date.now();
    let item = recoveryAttempts.get(key);

    if (!item || now >= item.windowStart + 15 * 60 * 1000) {
        item = {
            count: 0,
            windowStart: now,
            blockedUntil: 0
        };
    }

    item.count++;

    if (item.count >= 5) {
        item.blockedUntil = now + 15 * 60 * 1000;
    }

    recoveryAttempts.set(key, item);
}

// ================= CREATE DEFAULT TEACHER =================

async function initializeTeacher() {
    const username = process.env.ADMIN_USERNAME || "teacher";
    const password = process.env.ADMIN_PASSWORD;

    if (!password) {
        throw new Error("ADMIN_PASSWORD missing in .env");
    }

    const existing = db.prepare(
        "SELECT id FROM teachers WHERE username = ?"
    ).get(username);

    if (!existing) {
        const hashedPassword = await bcrypt.hash(password, 12);

        db.prepare(`
            INSERT INTO teachers (username, password)
            VALUES (?, ?)
        `).run(username, hashedPassword);

        console.log("Default teacher account created.");
    } else {
        console.log("Teacher account already exists.");
    }
}

// ================= PAGE ROUTES =================

function showLogin(req, res) {
    if (req.session.teacher) {
        return res.redirect("/dashboard");
    }

    res.sendFile(path.join(__dirname, "views", "login.html"));
}

app.get("/", showLogin);
app.get("/login", showLogin);

const pages = {
    "/dashboard": "dashboard.html",
    "/students": "students.html",
    "/attendance": "attendence.html",
    "/risk": "risk.html",
    "/followup": "fallowup.html"
};

for (const [route, file] of Object.entries(pages)) {
    app.get(route, requireTeacher, (req, res) => {
        res.sendFile(path.join(__dirname, "views", file));
    });
}

// ================= LOGIN =================

app.post("/api/login", async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: "Enter username and password."
            });
        }

        const teacher = db.prepare(
            "SELECT * FROM teachers WHERE username = ?"
        ).get(username.trim());

        if (!teacher || !(await bcrypt.compare(password, teacher.password))) {
            return res.status(401).json({
                success: false,
                message: "Invalid username or password."
            });
        }

        req.session.regenerate(err => {
            if (err) {
                return res.status(500).json({
                    success: false,
                    message: "Session creation failed."
                });
            }

            req.session.teacher = {
                id: teacher.id,
                username: teacher.username
            };

            res.json({
                success: true,
                message: "Login successful."
            });
        });

    } catch (error) {
        console.error("LOGIN ERROR:", error);
        res.status(500).json({
            success: false,
            message: "Login failed."
        });
    }
});

// ================= CHANGE PASSWORD =================

app.post("/api/change-password", async (req, res) => {
    try {
        const { username, currentPassword, newPassword } = req.body;

        if (!username || !currentPassword || !newPassword) {
            return res.status(400).json({
                success: false,
                message: "Please complete all fields."
            });
        }

        if (!validNewPassword(newPassword)) {
            return res.status(400).json({
                success: false,
                message: "New password must be between 8 and 100 characters."
            });
        }

        const teacher = db.prepare(
            "SELECT * FROM teachers WHERE username = ?"
        ).get(username.trim());

        if (!teacher || !(await bcrypt.compare(currentPassword, teacher.password))) {
            return res.status(401).json({
                success: false,
                message: "Username or current password is incorrect."
            });
        }

        if (currentPassword === newPassword) {
            return res.status(400).json({
                success: false,
                message: "New password must be different from current password."
            });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 12);

        db.prepare(
            "UPDATE teachers SET password = ? WHERE id = ?"
        ).run(hashedPassword, teacher.id);

        res.json({
            success: true,
            message: "Password changed successfully. You can now log in with your new password."
        });

    } catch (error) {
        console.error("CHANGE PASSWORD ERROR:", error);

        res.status(500).json({
            success: false,
            message: "Unable to change password."
        });
    }
});

// ================= FORGOT PASSWORD =================

app.post("/api/forgot-password", checkRecoveryLimit, async (req, res) => {
    try {
        const {
            username,
            recoveryCode,
            newPassword
        } = req.body;

        if (!username || !recoveryCode || !newPassword) {
            return res.status(400).json({
                success: false,
                message: "Please complete all fields."
            });
        }

        if (!validNewPassword(newPassword)) {
            return res.status(400).json({
                success: false,
                message: "New password must be between 8 and 100 characters."
            });
        }

        if (!process.env.PASSWORD_RECOVERY_CODE) {
            return res.status(503).json({
                success: false,
                message: "Password recovery is not configured. Contact the system administrator."
            });
        }

        const codeIsValid = recoveryCodeMatches(recoveryCode);

        if (!codeIsValid) {
            recordRecoveryFailure(req.recoveryAttemptKey);

            return res.status(401).json({
                success: false,
                message: "Invalid username or recovery code."
            });
        }

        const teacher = db.prepare(
            "SELECT * FROM teachers WHERE username = ?"
        ).get(username.trim());

        if (!teacher) {
            recordRecoveryFailure(req.recoveryAttemptKey);

            return res.status(401).json({
                success: false,
                message: "Invalid username or recovery code."
            });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 12);

        db.prepare(
            "UPDATE teachers SET password = ? WHERE id = ?"
        ).run(hashedPassword, teacher.id);

        recoveryAttempts.delete(req.recoveryAttemptKey);

        res.json({
            success: true,
            message: "Password reset successfully. You can now log in with your new password."
        });

    } catch (error) {
        console.error("FORGOT PASSWORD ERROR:", error);

        res.status(500).json({
            success: false,
            message: "Unable to reset password."
        });
    }
});

// ================= LOGOUT =================

app.post("/api/logout", requireTeacher, (req, res) => {
    req.session.destroy(err => {
        if (err) {
            return res.status(500).json({
                success: false,
                message: "Logout failed."
            });
        }

        res.clearCookie("school.sid");

        res.json({
            success: true,
            message: "Logged out."
        });
    });
});

// ================= CURRENT TEACHER =================

app.get("/api/me", requireTeacher, (req, res) => {
    res.json({
        success: true,
        teacher: req.session.teacher
    });
});

// ================= STUDENT MANAGEMENT =================

// Get students
app.get("/api/students", requireTeacher, (req, res) => {
    try {
        const students = db.prepare(
            "SELECT * FROM students ORDER BY id DESC"
        ).all();

        res.json({ success: true, students });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// Add student
app.post("/api/students", requireTeacher, (req, res) => {
    try {
        const { name, usn, class_name, phone, parent_phone } = req.body;

        if (!name?.trim() || !usn?.trim() || !class_name?.trim()) {
            return res.status(400).json({
                success: false,
                message: "Name, USN and class are required."
            });
        }

        const result = db.prepare(`
            INSERT INTO students
            (name, usn, class_name, phone, parent_phone)
            VALUES (?, ?, ?, ?, ?)
        `).run(
            name.trim(),
            usn.trim(),
            class_name.trim(),
            phone || "",
            parent_phone || ""
        );

        res.status(201).json({
            success: true,
            id: result.lastInsertRowid,
            message: "Student added successfully."
        });

    } catch (error) {
        console.error(error);
        res.status(409).json({
            success: false,
            message: "Student could not be added. Check duplicate USN."
        });
    }
});

// Update student
app.put("/api/students/:id", requireTeacher, (req, res) => {
    try {
        const { name, usn, class_name, phone, parent_phone } = req.body;

        if (!name?.trim() || !usn?.trim() || !class_name?.trim()) {
            return res.status(400).json({
                success: false,
                message: "Name, USN and class are required."
            });
        }

        const result = db.prepare(`
            UPDATE students
            SET name=?, usn=?, class_name=?, phone=?, parent_phone=?
            WHERE id=?
        `).run(
            name.trim(),
            usn.trim(),
            class_name.trim(),
            phone || "",
            parent_phone || "",
            req.params.id
        );

        if (!result.changes) {
            return res.status(404).json({
                success: false,
                message: "Student not found."
            });
        }

        res.json({
            success: true,
            message: "Student updated."
        });

    } catch (error) {
        console.error(error);
        res.status(409).json({
            success: false,
            message: "Update failed. Check duplicate USN."
        });
    }
});

// Delete student
app.delete("/api/students/:id", requireTeacher, (req, res) => {
    try {
        const result = db.prepare(
            "DELETE FROM students WHERE id=?"
        ).run(req.params.id);

        if (!result.changes) {
            return res.status(404).json({
                success: false,
                message: "Student not found."
            });
        }

        res.json({
            success: true,
            message: "Student deleted."
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ================= ATTENDANCE =================

// Get attendance records
app.get("/api/attendance", requireTeacher, (req, res) => {
    try {
        const records = req.query.date
            ? db.prepare(`
                SELECT a.*, s.name, s.usn, s.class_name
                FROM attendance a
                JOIN students s ON a.student_id=s.id
                WHERE attendance_date=?
                ORDER BY a.id DESC
            `).all(req.query.date)
            : db.prepare(`
                SELECT a.*, s.name, s.usn, s.class_name
                FROM attendance a
                JOIN students s ON a.student_id=s.id
                ORDER BY attendance_date DESC
            `).all();

        res.json({ success: true, records });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// Mark attendance
app.post("/api/attendance", requireTeacher, (req, res) => {
    try {
        const { student_id, attendance_date, status } = req.body;

        if (!student_id || !attendance_date ||
            !["Present", "Absent"].includes(status)) {
            return res.status(400).json({
                success: false,
                message: "Enter valid attendance details."
            });
        }

        db.prepare(`
            INSERT INTO attendance
            (student_id, attendance_date, status)
            VALUES (?, ?, ?)
            ON CONFLICT(student_id, attendance_date)
            DO UPDATE SET status=excluded.status
        `).run(student_id, attendance_date, status);

        res.json({
            success: true,
            message: "Attendance saved."
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ================= RISK DETECTION =================

function getRiskStudents() {
    return db.prepare(`
        SELECT
            s.id, s.name, s.usn, s.class_name,
            COUNT(a.id) AS total_days,
            SUM(CASE WHEN a.status='Present' THEN 1 ELSE 0 END) AS present_days,
            ROUND(
                100.0 * SUM(CASE WHEN a.status='Present' THEN 1 ELSE 0 END)
                / NULLIF(COUNT(a.id), 0), 2
            ) AS attendance_percentage
        FROM students s
        LEFT JOIN attendance a ON s.id=a.student_id
        GROUP BY s.id
    `).all().map(student => {
        const p = student.attendance_percentage;

        let risk = "No Data";

        if (student.total_days > 0) {
            risk = p < 75 ? "High" : p < 85 ? "Medium" : "Low";
        }

        return { ...student, risk };
    });
}

// Get risk records
app.get("/api/risk", requireTeacher, (req, res) => {
    try {
        res.json({
            success: true,
            students: getRiskStudents()
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ================= FOLLOW-UP MANAGEMENT =================

// Get follow-ups
app.get("/api/followups", requireTeacher, (req, res) => {
    try {
        const records = db.prepare(`
            SELECT f.*, s.name, s.usn
            FROM followups f
            JOIN students s ON f.student_id=s.id
            ORDER BY f.id DESC
        `).all();

        res.json({ success: true, records });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// Add follow-up
app.post("/api/followups", requireTeacher, (req, res) => {
    try {
        const {
            student_id,
            followup_date,
            next_date,
            contact_type,
            description
        } = req.body;

        if (!student_id || !followup_date || !contact_type ||
            !description?.trim()) {
            return res.status(400).json({
                success: false,
                message: "Complete all required fields."
            });
        }

        db.prepare(`
            INSERT INTO followups
            (student_id, followup_date, next_date, contact_type, description)
            VALUES (?, ?, ?, ?, ?)
        `).run(
            student_id,
            followup_date,
            next_date || null,
            contact_type,
            description.trim()
        );

        res.status(201).json({
            success: true,
            message: "Follow-up recorded."
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// Edit follow-up
app.put("/api/followups/:id", requireTeacher, (req, res) => {
    try {
        const {
            student_id,
            followup_date,
            next_date,
            contact_type,
            description
        } = req.body;

        if (!student_id || !followup_date || !contact_type ||
            !description?.trim()) {
            return res.status(400).json({
                success: false,
                message: "Complete all required fields."
            });
        }

        const result = db.prepare(`
            UPDATE followups
            SET student_id=?,
                followup_date=?,
                next_date=?,
                contact_type=?,
                description=?
            WHERE id=?
        `).run(
            student_id,
            followup_date,
            next_date || null,
            contact_type,
            description.trim(),
            req.params.id
        );

        if (!result.changes) {
            return res.status(404).json({
                success: false,
                message: "Follow-up not found."
            });
        }

        res.json({
            success: true,
            message: "Follow-up updated successfully."
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// Delete follow-up
app.delete("/api/followups/:id", requireTeacher, (req, res) => {
    try {
        const result = db.prepare(
            "DELETE FROM followups WHERE id=?"
        ).run(req.params.id);

        if (!result.changes) {
            return res.status(404).json({
                success: false,
                message: "Follow-up not found."
            });
        }

        res.json({
            success: true,
            message: "Follow-up deleted successfully."
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// Update follow-up status
app.patch("/api/followups/:id", requireTeacher, (req, res) => {
    try {
        const { status } = req.body;

        if (!["Pending", "Completed"].includes(status)) {
            return res.status(400).json({
                success: false,
                message: "Invalid follow-up status."
            });
        }

        const result = db.prepare(
            "UPDATE followups SET status=? WHERE id=?"
        ).run(status, req.params.id);

        if (!result.changes) {
            return res.status(404).json({
                success: false,
                message: "Follow-up not found."
            });
        }

        res.json({
            success: true,
            message: "Follow-up status updated."
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ================= DASHBOARD STATISTICS =================

app.get("/api/dashboard", requireTeacher, (req, res) => {
    try {
        const totalStudents = db.prepare(
            "SELECT COUNT(*) AS count FROM students"
        ).get().count;

        const today = new Date().toLocaleDateString("en-CA", {
            timeZone: "Asia/Kolkata"
        });

        const attendance = db.prepare(`
            SELECT
                COUNT(*) AS marked,
                SUM(CASE WHEN status='Present' THEN 1 ELSE 0 END) AS present,
                SUM(CASE WHEN status='Absent' THEN 1 ELSE 0 END) AS absent
            FROM attendance
            WHERE attendance_date=?
        `).get(today);

        const risks = getRiskStudents();

        res.json({
            success: true,
            totalStudents,
            presentToday: attendance.present || 0,
            absentToday: attendance.absent || 0,
            notMarked: totalStudents - attendance.marked,
            highRisk: risks.filter(s => s.risk === "High").length,
            mediumRisk: risks.filter(s => s.risk === "Medium").length,
            lowRisk: risks.filter(s => s.risk === "Low").length
        });

    } catch (error) {
        console.error("DASHBOARD API ERROR:", error);

        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ================= ERROR HANDLING =================

app.use((err, req, res, next) => {
    console.error("SERVER ERROR:", err);

    if (req.path.startsWith("/api/")) {
        return res.status(500).json({
            success: false,
            message: err.message || "Internal server error."
        });
    }

    res.status(500).send("Internal Server Error");
});

// ================= START SERVER =================

async function startServer() {
    try {
        await initializeTeacher();

        app.listen(PORT, () => {
            console.log("");
            console.log("==================================");
            console.log(" SCHOOL DROPOUT TRACKING SYSTEM");
            console.log("==================================");
            console.log("Server: http://localhost:" + PORT);
            console.log("Login: http://localhost:" + PORT + "/login");
            console.log("Username:", process.env.ADMIN_USERNAME || "teacher");
            console.log("==================================");
        });

    } catch (error) {
        console.error("SERVER ERROR:", error.message);
        process.exit(1);
    }
}

startServer();
