const adminRouter = require("express").Router();
const prisma = require("../db/prisma-client");
const bcrypt = require("bcryptjs");
const { authMiddleware, roleMiddleware } = require("../middlewares/auth");
const {
  generateAccessToken,
  generateRefreshToken,
} = require("../utils/generateToken");

// sample protected route reserved for admin panel
adminRouter.get(
  "/protected",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  (req, res) => {
    try {
      res.status(200).send("welcome Admin to this protected route");
    } catch (e) {
      res.status(404).send(e);
    }
  }
);
// access all vendors
adminRouter.get(
  "/vendors",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  async (req, res) => {
    try {
      const vendors = await prisma.vendor.findMany();
      if (!vendors) {
        return res.status(400).send("no vendors available");
      }
      res.status(200).send(vendors);
    } catch (e) {
      res.status(403).send("access denied");
    }
  }
);

// get a vendor by ID
adminRouter.get(
  "/vendors/:id",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  async (req, res) => {
    const vId = req.params.id;
    try {
      const vendorById = await prisma.vendor.findUnique({
        where: {
          id: vId,
        },
      });
      res.status(200).send(vendorById);
    } catch (e) {
      res.status(403).send("access unauthorized");
    }
  }
);
// admin removes a user
adminRouter.delete(
  "/user/delete/:id",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  async (req, res) => {
    const dId = req.params.id;
    try {
      const delUser = await prisma.user.delete({
        where: { id: dId },
      });
      res.status(200).send("user deleted by admin");
    } catch (e) {
      res.status(403).send("user deletion access denied");
    }
  }
);

// admin removes a vendor
adminRouter.delete(
  "/vendor/delete/:id",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  async (req, res) => {
    const vId = req.params.id;
    try {
      const delVendor = await prisma.vendor.delete({
        where: { id: vId },
      });
      res.status(200).send("vendor deleted by admin");
    } catch (e) {
      res.status(403).send("cannot remove vendor");
    }
  }
);
// admin login to dashboard
adminRouter.post("/login", async (req, res) => {
  //get credentials
  const { email, pass } = req.body;
  try {
    const user = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });
    if (!user) {
      return res.status(403).send("invalid user");
    }
    const isMatch = bcrypt.compare(pass, user.password);
    if (!isMatch) {
      return res.status(403).send("invalid credentials");
    }
    // generate token if admin
    if (user.role !== "ADMIN") {
      return res.status(403).send("unauthorized access denied");
    }
    const adminAccessToken = generateAccessToken(user);
    res.status(200).json({ adminAccessToken, admin: { ...user } });
  } catch (e) {
    res.status(404).send("unable to login as admin");
  }
});

// admin creation route by another admin
adminRouter.patch(
  "/create-admin",
  authMiddleware,
  roleMiddleware(["ADMIN"]),
  async (req, res) => {
    const email = req.body;
    if (!email) {
      return res.status(403).send("invalid credentials");
    }
    try {
      const user = await prisma.user.findUnique({
        where: {
          email: email,
        },
      });
      // change the user role to admin
      const newAdmin = await prisma.user.update({
        where: {
          id: user.id,
        },
        data: {
          role: "ADMIN",
        },
      });
      res.status(200).send(newAdmin);
    } catch (e) {
      res.status(400).send("error creating admin");
    }
  }
);
module.exports = adminRouter;
