const router = require("express").Router();
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const prisma = require("../db/prisma-client");
const comPass = require("../utils/comparePass");
const {
  generateAccessToken,
  generateRefreshToken,
} = require("../utils/generateToken");
const { authMiddleware, roleMiddleware } = require("../middlewares/auth");
// registration
router.post("/register", async (req, res) => {
  const { name, email, password, role } = req.body;
  try {
    // hash the password
    const hashed_pass = await bcrypt.hash(password, 10);
    // store to db
    const newUser = await prisma.user.create({
      data: { name, email, password: hashed_pass, role },
    });
    res.status(200).send(newUser);
  } catch (e) {
    res.status(400).send("failed to register");
    console.log(e);
  }
});
// user log in route
router.post("/login", async (req, res) => {
  const { email, password } = req.body;
  // fetch user by email to confirm existence
  const user = await prisma.user.findUnique({
    where: {
      email: email,
    },
  });
  if (!user) {
    res.status(400).send("invalid login credentials");
  }
  // step-2: compare passwords
  const isMatch = comPass(password, user.password);
  if (!isMatch) {
    res.status(404).send("invalid login credentials");
  }
  // user verified with email and pass: gen token
  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);
  //res.status(200).send(accessToken);
  // set refresh token as http-only cookie
  res.cookie("refreshToken", refreshToken, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
  });
  res.status(200).json({
    accessToken,
    Theuser: {
      id: user.id,
      name: user.name,
      email: user.email,
    },
  });
});

// user protectec route
router.get("/profile", authMiddleware, async (req, res) => {
  res.status(200).send(req.user);
});

// // get all users if ADMIN only: protected route
router.get(
  "/all",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  async (req, res) => {
    const allUsers = await prisma.user.findMany();
    res.status(200).send(allUsers);
  }
);

//refresh token route to gen new access token upon verifying refresh token
router.post("/refresh-token", async (req, res) => {
  const refreshToken = req.cookies.refreshToken;
  if (!refreshToken) {
    return res.status(401).send("no refresh token");
  }
  try {
    // verify the token
    const decoded = jwt.verify(refreshToken, process.env.secret_refresh);
    const user = await prisma.user.findUnique({
      where: { id: decoded.id },
    });
    // gen new access token for the user
    const newAccessToken = jwt.sign(
      { id: user.is, email: user.email },
      process.env.secret_sauce,
      { expiresIn: "10m" }
    );
    res.status(200).json({ accessToken: newAccessToken, user: { ...user } });
  } catch (e) {
    res.status(500).send("internal server error");
  }
});

//testing home route
// router.get("/homepage", (req, res) => {
//   res.send("this is homepage test route");
// });

module.exports = router;
