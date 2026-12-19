import User from "../models/user.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import logger from "../utils/logger.js";
const registerUser = async (req, res) => {
    try {
        // 1. Extract email and password from req.body
          const email=req.body.email;
          const password=req.body.password;
          // not empty and valid format
        if (
    typeof email !== "string" ||
    typeof password !== "string" ||
    !email.trim() ||
    !password
   ) {
    return res.status(400).json({
        message: "Email and password are required"
    });
    } 
    // normalize email
        const normalizedEmail=email.trim().toLowerCase();
        // password length check
         if (password.length < 8) {
    return res.status(400).json({
        message: "Password must be at least 8 characters long"
    });
}
         if (Buffer.byteLength(password, "utf8") > 72) {
    return res.status(400).json({
        message: "Password cannot exceed 72 bytes"
    });
} 
       // valid email format
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
         if (!emailRegex.test(normalizedEmail)) {
    return res.status(400).json({
        message: "Invalid email format"
    });
}
        // user already exists
        const existingUser = await User.findOne({
    email: normalizedEmail
});
     if(existingUser){
        return res.status(409).json({
             message:"email already registered"
        });
     }
      // hash 
      const passwordHash = await bcrypt.hash(password, 12);
      // create user
      const newuser= await User.create({
            email:normalizedEmail,
            passwordHash:passwordHash
      });
      return res.status(201).json(
        {
           message:"user registeration successfull",
           user:{
              id:newuser._id,
              email: newuser.email
           }
        }
      );
    }
    catch (error) {
        // Handle errors
         if (error.code === 11000) {
        return res.status(409).json({
            message: "Email already registered"
        });
    }

    logger.error({ err: error.message }, "Registration error");

    return res.status(500).json({
        message: "Internal server error"
    });
    }
};
const loginUser =async (req,res)=>{
   try{
         // 1. Extract email and password from req.body
        const email=req.body.email;
        const password=req.body.password;
           if (
    typeof email !== "string" ||
    typeof password !== "string" ||
    !email.trim() ||
    !password
   ) {
    return res.status(400).json({
        message: "Email and password are required"
    });
    }
        const normalizedEmail= email.trim().toLowerCase();
        const user = await User.findOne({ email:normalizedEmail }).select("+passwordHash");
        if(!user){
            return res.status(401).json(
                {
                    message:"invalid email or password"
                }
            )
        }
       const isMatch = await bcrypt.compare(
              password,
              user.passwordHash
       );
       if(!isMatch){
           return res.status(401).json(
                {
                    message:"invalid email or password"
                }
            )
       }
       //jwt.sign(payload, secret, options);
       if(!process.env.JWT_SECRET){
          throw new Error("JWT_SECRET is not configured");
       }
       const token= jwt.sign({
        userId: user._id
       },
         process.env.JWT_SECRET,
       {
         algorithm: "HS256",
         issuer: "linkguard",
         expiresIn: process.env.JWT_EXPIRES_IN || "1d"
       }
    )
     return res.status(200).json(
        {
            message:"login successfull",
            user:{
                id:user._id,
                email:user.email
            },
            token:token
        }
     );
   }
   catch(error){
        console.error("Login error:", error.message);
    return res.status(500).json({
        message: "Internal server error"
    });
   }
};
const getMe= async(req,res)=>{
    try{
      const id=req.user.id;
      const user= await User.findById(id);
      if(!user){
        return res.status(404).json(
            {
                message:"user not found"
            }
        )
      }
      return res.status(200).json(
        {
            user:{
                id:user._id,
                email:user.email
            }
        }
      )
    }
    catch(error){
    console.error("Session lookup error:", error.message);
    return res.status(500).json({
        message: "Internal server error"
    });
    }
};
export {registerUser,loginUser,getMe};
