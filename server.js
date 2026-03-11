const express = require("express")
const mongoose = require("mongoose")
const cors = require("cors")
const bcrypt = require("bcrypt")
const jwt = require("jsonwebtoken")
require("dotenv").config()

const app = express()

app.use(cors())
app.use(express.json())

// -------------------
// MongoDB Connection
// -------------------

mongoose.connect(process.env.MONGO_URI)
.then(()=>console.log("MongoDB Connected"))
.catch(err=>console.log(err))

// -------------------
// Models
// -------------------

const userSchema = new mongoose.Schema({

name:String,

email:{
type:String,
unique:true
},

password:String,

role:{
type:String,
enum:["admin","student"],
default:"student"
},

department:String,
semester:String

},{timestamps:true})

const User = mongoose.model("User",userSchema)


const examSchema = new mongoose.Schema({

examName:String,
subject:String,
department:String,
semester:String,
date:String,
startTime:String,
endTime:String,
roomNumber:String,
invigilator:String,

createdBy:{
type:mongoose.Schema.Types.ObjectId,
ref:"User"
}

},{timestamps:true})

const Exam = mongoose.model("Exam",examSchema)


// -------------------
// Middleware
// -------------------

const authMiddleware = (req,res,next)=>{

const token = req.headers.authorization

if(!token) return res.status(401).json({message:"No token provided"})

try{

const decoded = jwt.verify(token.split(" ")[1],process.env.JWT_SECRET)

req.user = decoded

next()

}catch(err){

res.status(401).json({message:"Invalid token"})

}

}

const adminMiddleware = (req,res,next)=>{

if(req.user.role !== "admin"){

return res.status(403).json({message:"Admin access required"})

}

next()

}

// -------------------
// Auth APIs
// -------------------

app.post("/api/auth/register",async(req,res)=>{

try{

const {name,email,password,role,department,semester} = req.body

const hashedPassword = await bcrypt.hash(password,10)

const user = await User.create({

name,
email,
password:hashedPassword,
role,
department,
semester

})

res.json(user)

}catch(err){

res.status(500).json(err)

}

})


app.post("/api/auth/login",async(req,res)=>{

try{

const {email,password} = req.body

const user = await User.findOne({email})

if(!user){

return res.status(400).json({message:"User not found"})
}

const isMatch = await bcrypt.compare(password,user.password)

if(!isMatch){

return res.status(400).json({message:"Invalid password"})
}

const token = jwt.sign({

id:user._id,
role:user.role,
department:user.department,
semester:user.semester

},process.env.JWT_SECRET,{expiresIn:"1d"})

res.json({token,user})

}catch(err){

res.status(500).json(err)

}

})


app.get("/api/auth/profile",authMiddleware,async(req,res)=>{

const user = await User.findById(req.user.id).select("-password")

res.json(user)

})


// -------------------
// Exam APIs (Admin)
// -------------------

app.post("/api/exams",authMiddleware,adminMiddleware,async(req,res)=>{

try{

const exam = await Exam.create({

...req.body,
createdBy:req.user.id

})

res.json(exam)

}catch(err){

res.status(500).json(err)

}

})


app.get("/api/exams",authMiddleware,adminMiddleware,async(req,res)=>{

const exams = await Exam.find()

res.json(exams)

})


app.put("/api/exams/:id",authMiddleware,adminMiddleware,async(req,res)=>{

const exam = await Exam.findByIdAndUpdate(

req.params.id,
req.body,
{new:true}

)

res.json(exam)

})


app.delete("/api/exams/:id",authMiddleware,adminMiddleware,async(req,res)=>{

await Exam.findByIdAndDelete(req.params.id)

res.json({message:"Exam deleted"})

})


// -------------------
// Student Exam API
// -------------------

app.get("/api/exams/student/:department/:semester",authMiddleware,async(req,res)=>{

const exams = await Exam.find({

department:req.params.department,
semester:req.params.semester

})

res.json(exams)

})


// -------------------
// Start Server
// -------------------

app.listen(process.env.PORT,()=>{

console.log(`Server running on port ${process.env.PORT}`)

})