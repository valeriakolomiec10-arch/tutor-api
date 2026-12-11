require('dotenv').config();
const {PrismaClient}=require('@prisma/client');
const bcrypt=require('bcryptjs');
const db=new PrismaClient();
(async()=>{const {ADMIN_EMAIL:email,ADMIN_PASSWORD:password}=process.env;if(!email||!password||password.length<8)throw Error('Set ADMIN_EMAIL and ADMIN_PASSWORD'); const hash=await bcrypt.hash(password,12);await db.user.upsert({where:{email},create:{email,name:'Admin',password:hash,role:'ADMIN'},update:{password:hash,role:'ADMIN'}});})().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>db.$disconnect());
