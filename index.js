const express = require("express");
const session = require("express-session");
const bodyParser = require("body-parser");
const bcrypt = require("bcryptjs");
const path = require("path");
const mongoose = require("mongoose");

const app = express();
const PORT = 3000;

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname)));

app.use(
  session({
    secret: "supersecretkey",
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 30 * 24 * 60 * 60 * 1000 }, // 1 month
  })
);

// ----------------- MongoDB -----------------
mongoose.connect("mongodb://127.0.0.1:27017/hackathonDB")
  .then(() => console.log("Connected to MongoDB"))
  .catch(err => console.error("Connection failed:", err));

// ----------------- Schemas -----------------
const userSchema = new mongoose.Schema({
  name: String,
  college: String,
  branch: String,
  rollno: String,
  year: Number,
  email: { type: String, unique: true },
  role: { type: String, enum: ["admin", "participant"], required: true },
  passwordHash: String
});
const User = mongoose.model("User", userSchema);

const eventSchema = new mongoose.Schema({
  name: String,
  status: { type: String, enum: ["Upcoming", "Ongoing", "Past"], required: true },
  date: Date,
  description: String,
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" }
});
const Event = mongoose.model("Event", eventSchema);

const registrationSchema = new mongoose.Schema({
  event: { type: mongoose.Schema.Types.ObjectId, ref: "Event" },
  participant: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  fullName: String,
  email: String,
  reason: String,
  appliedAt: { type: Date, default: Date.now }
});
const Registration = mongoose.model("Registration", registrationSchema);

// ----------------- Middleware -----------------
function isAuth(req, res, next) {
  if (req.session.user) return next();
  res.redirect("/login");
}
function isRole(role) {
  return (req, res, next) => {
    if (req.session.user && req.session.user.role === role) return next();
    if (req.session.user) return res.redirect("/dashboard");
    res.redirect("/login");
  };
}

// ----------------- Pages -----------------
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "home.html")));
app.get("/login", (req, res) => {
  if (req.session.user) return res.redirect("/dashboard");
  res.sendFile(path.join(__dirname, "login.html"));
});
app.get("/register", (req, res) => res.sendFile(path.join(__dirname, "register.html")));

// ----------------- Auth -----------------
app.post("/register", async (req, res) => {
  const { name, college, branch, rollno, year, email, password, role } = req.body;

  if (!["admin", "participant"].includes(role?.toLowerCase()))
    return res.status(400).send("Invalid role");

  const existing = await User.findOne({ email: email.toLowerCase() });
  if (existing) return res.send("User exists. <a href='/login'>Login</a>");

  const newUser = new User({
    name,
    college,
    branch,
    rollno,
    year,
    email,
    role: role.toLowerCase(),
    passwordHash: bcrypt.hashSync(password, 10)
  });

  await newUser.save();
  res.send("Registration successful! <a href='/login'>Login</a>");
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email: email.toLowerCase() });

  if (!user || !bcrypt.compareSync(password, user.passwordHash))
    return res.send("Invalid email or password. <a href='/login'>Try again</a>");

  req.session.user = { email: user.email, name: user.name, role: user.role, id: user._id };
  res.redirect("/dashboard");
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

// ----------------- Dashboards -----------------
app.get("/dashboard", isAuth, (req, res) => {
  if (req.session.user.role === "admin") return res.redirect("/admin");
  return res.redirect("/participant");
});

app.get("/admin", isAuth, isRole("admin"), (req, res) =>
  res.sendFile(path.join(__dirname, "admin.html"))
);
app.get("/participant", isAuth, isRole("participant"), (req, res) =>
  res.sendFile(path.join(__dirname, "participant.html"))
);

// ----------------- Events API -----------------
app.get("/api/events", isAuth, async (req, res) => {
  const events = await Event.find();
  res.json(events);
});

app.post("/api/events", isAuth, isRole("admin"), async (req, res) => {
  const { name, status, date, description } = req.body;

  const newEvent = new Event({
    name,
    status,
    date,
    description,
    createdBy: req.session.user.id
  });

  await newEvent.save();
  res.json({ message: "Event created!", event: newEvent });
});

app.put("/api/events/:id", isAuth, isRole("admin"), async (req, res) => {
  const { id } = req.params;
  const { name, status, date, description } = req.body;

  const updated = await Event.findByIdAndUpdate(
    id,
    { name, status, date, description },
    { new: true }
  );

  res.json(updated);
});

// ----------------- Registration API -----------------
app.post("/api/events/:id/register", isAuth, isRole("participant"), async (req, res) => {
  const { id } = req.params;
  const { fullName, email, reason } = req.body;

  const already = await Registration.findOne({ event: id, participant: req.session.user.id });
  if (already) return res.status(400).send("Already registered");

  const reg = new Registration({
    event: id,
    participant: req.session.user.id,
    fullName,
    email,
    reason
  });

  await reg.save();
  res.json({ message: "Registered successfully!", registration: reg });
});

// ----------------- Change Password -----------------
app.post("/change-password", isAuth, async (req, res) => {
  const { oldPassword, newPassword, confirmPassword } = req.body;
  const user = await User.findOne({ email: req.session.user.email });

  if (!user) return res.status(400).send("User not found");
  if (!bcrypt.compareSync(oldPassword, user.passwordHash))
    return res.status(400).send("Old password incorrect");
  if (newPassword !== confirmPassword)
    return res.status(400).send("Passwords do not match");

  user.passwordHash = bcrypt.hashSync(newPassword, 10);
  await user.save();
  return res.send("Password changed successfully");
});

// ----------------- Start Server -----------------
app.listen(PORT, () =>
  console.log(`Server running on http://localhost:${PORT}`)
);
