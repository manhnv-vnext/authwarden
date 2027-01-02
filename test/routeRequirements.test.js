import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

// [name, file, source, what the POST or DELETE route asks for]
const CASES = [

['express inline','a.js',`const express=require('express');const app=express();
app.delete('/users/:id', requireAuth, requireRole('admin','ops'), async (req,res)=>{ await checkRole('nobody'); res.end() });`,['role:admin|ops']],
['express const','a.js',`const express=require('express');const router=express.Router();
const managers=[requireAuth, requireRole('manager')];
router.post('/x', managers, (req,res)=>res.end());`,['role:manager']],
['express use','a.js',`const express=require('express');const router=express.Router();
router.use(requireAuth);
router.use(requireRole('admin'));
router.post('/x', (req,res)=>res.end());`,['role:admin']],
['express use with a path','a.js',`const express=require('express');const router=express.Router();
router.use(requireAuth);
router.use('/admin', requireRole('admin'));
router.post('/x', (req,res)=>res.end());`,undefined],
['express adminOnly','a.js',`const express=require('express');const router=express.Router();
router.post('/x', requireAuth, adminOnly, (req,res)=>res.end());`,['role:admin']],
['express handler creates a role','a.js',`const express=require('express');const router=express.Router();
router.post('/roles', requireAuth, createRole('x'), listRoles);`,undefined],
['nest','a.ts',`import { Controller, Post, UseGuards } from '@nestjs/common';
@Controller('a')
@UseGuards(AuthGuard('jwt'), RolesGuard)
export class A {
  @Post('x')
  @Roles(Role.Admin)
  x() { return checkRole('b'); }
  @Post('y')
  @Roles(Role.User)
  y() { return 1; }
}`,['role:admin']],
['fastapi','a.py',`from fastapi import FastAPI, Security, Depends
app = FastAPI()

@app.get("/other")
def other(user=Security(get_current_user, scopes=["no"])):
    pass

@app.post("/x", tags=["a"])
def x(
    user=Security(get_current_user, scopes=["orders:write", "orders:read"]),
):
    return has_role("b")
`,['scope:orders:read','scope:orders:write']],
['fastapi superuser','a.py',`from fastapi import FastAPI, Depends
app = FastAPI()

@app.post("/x", dependencies=[Depends(get_current_active_superuser)])
def x():
    return 1
`,['role:superuser']],
['flask','a.py',`from flask import Flask
app = Flask(__name__)

@app.route("/x", methods=["POST"])
@login_required
@roles_required("admin")
def x():
    return 1
`,['role:admin']],
['spring','A.java',`@RestController
@PreAuthorize("isAuthenticated()")
public class A {
  @PreAuthorize("hasAnyRole('ADMIN','OPS')")
  @PostMapping("/x")
  public void x() { hasRole("NO"); }
  @PostMapping("/y")
  public void y() { }
}`,['role:admin|ops']],
['aspnet','A.cs',`[ApiController]
[Route("a")]
[Authorize(Roles = "Admin,Manager")]
public class A : ControllerBase {
  [HttpPost("x")]
  [Authorize(Policy = "CanEdit")]
  public IActionResult X() { return Ok(); }
}`,['policy:CanEdit','role:admin|manager']],
['go constants','main.go',`package main
import "github.com/gin-gonic/gin"
func main() {
	r := gin.Default()
	g := r.Group("/a", AuthRequired())
	g.POST("/x", pm(create, auth.PermListsManage))
	r.Run()
}
func AuthRequired() gin.HandlerFunc { return func(c *gin.Context) { if c.GetHeader("Authorization") != secret { c.AbortWithStatus(401); return }; c.Next() } }
`,['permission:ListsManage']],
['go','main.go',`package main
import "github.com/gin-gonic/gin"
func main() {
	r := gin.Default()
	g := r.Group("/a", AuthRequired())
	g.POST("/x", RequireRole("admin"), create)
	r.Run()
}
func AuthRequired() gin.HandlerFunc { return func(c *gin.Context) { if c.GetHeader("Authorization") != secret { c.AbortWithStatus(401); return }; c.Next() } }
`,['role:admin']],
];

for (const [name, file, source, want] of CASES) {
  test(`requires: ${name}`, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-requires-'));
    try {
      fs.writeFileSync(path.join(dir, file), source);
      const { routes } = await runScan(dir, {});
      assert.deepEqual(routes.find(r => r.method === 'POST' || r.method === 'DELETE')?.requires, want);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}
