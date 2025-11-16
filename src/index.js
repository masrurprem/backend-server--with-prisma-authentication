const express = require("express");
const app = express();
const router = require("./routes/userRouter");
const adminRouter = require("./routes/adminRouter");
const cookieParser = require("cookie-parser");

const port = process.env.PORT || 3000;

app.use(express.json());
app.use(cookieParser());
app.use("/user", router);
app.use("/admin", adminRouter);

app.listen(port, (err) => {
  if (err) {
    console.log("error connecting to the server");
  }
  console.log(`server listening on http//:localhost:${port}`);
});
