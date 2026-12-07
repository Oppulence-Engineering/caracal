#!/usr/bin/env node
// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Builds and verifies Caracal's cross-module workspace dependency graph across TypeScript, Go, and Python modules using real AST/manifest parsing.

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, posix, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GRAPH_PATH = resolve(root, 'verification/graph/dependencyGraph.json')

function walkFiles(dir, predicate, out = []) {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === 'dist' || entry === '.git' || entry === '.venv' || entry === 'coverage') continue
    const full = resolve(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) walkFiles(full, predicate, out)
    else if (predicate(full)) out.push(full)
  }
  return out
}

function toPosix(p) {
  return p.replaceAll('\\', '/')
}

export function extractTsModuleSpecifiers(filePath, sourceText) {
  const pre = ts.preProcessFile(sourceText, true, true)
  const specs = new Set()
  for (const imp of pre.importedFiles ?? []) {
    if (imp.fileName) specs.add(imp.fileName)
  }
  return [...specs]
}

function discoverWorkspaces() {
  const modules = new Map()
  const packageJsonFiles = [
    ...walkFiles(resolve(root, 'packages'), (f) => f.endsWith('/package.json')),
    ...walkFiles(resolve(root, 'apps'), (f) => f.endsWith('/package.json')),
  ]
  for (const file of packageJsonFiles) {
    const relDir = toPosix(relative(root, dirname(file)))
    const pkg = JSON.parse(readFileSync(file, 'utf8'))
    const deps = Object.keys({ ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}), ...(pkg.peerDependencies ?? {}) }).filter((d) =>
      d.startsWith('@caracalai/'),
    )
    modules.set(relDir, {
      id: relDir,
      name: pkg.name ?? relDir,
      language: 'typescript',
      layer: classifyLayer(relDir),
      directDeps: [],
      declaredPackageDeps: deps.sort(),
    })
  }

  const goModFiles = [
    ...walkFiles(resolve(root, 'packages'), (f) => f.endsWith('/go.mod')),
    ...walkFiles(resolve(root, 'services'), (f) => f.endsWith('/go.mod')),
  ]
  const goModulePathToDir = new Map()
  for (const file of goModFiles) {
    const relDir = toPosix(relative(root, dirname(file)))
    const text = readFileSync(file, 'utf8')
    const modMatch = text.match(/^module\s+(\S+)/m)
    const modName = modMatch ? modMatch[1] : relDir
    goModulePathToDir.set(modName, relDir)
    modules.set(relDir, {
      id: relDir,
      name: modName,
      language: 'go',
      layer: classifyLayer(relDir),
      directDeps: [],
      declaredPackageDeps: [],
    })
  }

  const pyProjectFiles = walkFiles(resolve(root, 'packages'), (f) => f.endsWith('/pyproject.toml'))
  const pyPkgNameToDir = new Map()
  for (const file of pyProjectFiles) {
    const relDir = toPosix(relative(root, dirname(file)))
    const text = readFileSync(file, 'utf8')
    const nameMatch = text.match(/^\s*name\s*=\s*["']([^"']+)["']/m)
    const pkgName = nameMatch ? nameMatch[1] : relDir
    pyPkgNameToDir.set(pkgName, relDir)
    pyPkgNameToDir.set(pkgName.replaceAll('-', '_'), relDir)
    modules.set(relDir, {
      id: relDir,
      name: pkgName,
      language: 'python',
      layer: classifyLayer(relDir),
      directDeps: [],
      declaredPackageDeps: [],
    })
  }

  // Map @caracalai/* package names to workspace dirs
  const pkgNameToDir = new Map()
  for (const [dir, info] of modules.entries()) {
    if (info.language === 'typescript') pkgNameToDir.set(info.name, dir)
  }

  // Extract actual TS/JS imports via TypeScript compiler preProcessFile (ignores comments and template-literal doc snippets)
  for (const [dir, info] of modules.entries()) {
    if (info.language !== 'typescript') continue
    const depSet = new Set()
    const srcDir = resolve(root, dir, 'src')
    const files = walkFiles(srcDir, (f) => /\.(ts|tsx|mjs|js)$/.test(f))
    for (const file of files) {
      const text = readFileSync(file, 'utf8')
      for (const spec of extractTsModuleSpecifiers(file, text)) {
        if (spec.startsWith('@caracalai/')) {
          const pkgName = spec.split('/').slice(0, 2).join('/')
          const targetDir = pkgNameToDir.get(pkgName)
          if (targetDir && targetDir !== dir) depSet.add(targetDir)
        } else if (spec.startsWith('.')) {
          const resolvedRel = toPosix(relative(root, resolve(dirname(file), spec)))
          for (const candidateDir of modules.keys()) {
            if (candidateDir !== dir && resolvedRel.startsWith(`${candidateDir}/`)) {
              depSet.add(candidateDir)
            }
          }
        }
      }
    }
    info.directDeps = [...depSet].sort()
  }

  // Extract Go module dependencies from go.mod
  for (const [dir, info] of modules.entries()) {
    if (info.language !== 'go') continue
    const depSet = new Set()
    const text = readFileSync(resolve(root, dir, 'go.mod'), 'utf8')
    for (const [modName, targetDir] of goModulePathToDir.entries()) {
      if (targetDir !== dir && text.includes(modName)) {
        depSet.add(targetDir)
      }
    }
    info.directDeps = [...depSet].sort()
  }

  // Extract Python dependencies from pyproject.toml and .py imports
  for (const [dir, info] of modules.entries()) {
    if (info.language !== 'python') continue
    const depSet = new Set()
    const pyprojectText = readFileSync(resolve(root, dir, 'pyproject.toml'), 'utf8')
    for (const [pkgName, targetDir] of pyPkgNameToDir.entries()) {
      if (targetDir !== dir && new RegExp(`["']${pkgName.replaceAll('-', '[-_]')}[^"']*["']`).test(pyprojectText)) {
        depSet.add(targetDir)
      }
    }
    const pyFiles = walkFiles(resolve(root, dir), (f) => f.endsWith('.py'))
    for (const file of pyFiles) {
      const text = readFileSync(file, 'utf8')
      for (const m of text.matchAll(/^\s*(?:from|import)\s+(caracalai[a-z0-9_]*)/gm)) {
        const targetDir = pyPkgNameToDir.get(m[1])
        if (targetDir && targetDir !== dir) depSet.add(targetDir)
      }
    }
    info.directDeps = [...depSet].sort()
  }

  return modules
}

export function classifyLayer(dir) {
  if (dir.startsWith('packages/core/') || dir.startsWith('packages/serverCore/') || dir.startsWith('packages/adminAudit/')) {
    return 'foundation'
  }
  if (
    dir.startsWith('packages/identity/') ||
    dir.startsWith('packages/oauth/') ||
    dir.startsWith('packages/revocation/') ||
    dir.startsWith('packages/verify/') ||
    dir.startsWith('packages/backends/')
  ) {
    return 'protocol'
  }
  if (
    dir.startsWith('packages/sdk/') ||
    dir.startsWith('packages/admin/') ||
    dir.startsWith('packages/adapters/') ||
    dir === 'packages/engine'
  ) {
    return 'client'
  }
  if (dir === 'apps/web') return 'frontend'
  if (dir.startsWith('apps/')) return 'app'
  if (dir.startsWith('services/')) return 'service'
  return 'other'
}

export function buildGraph() {
  const modules = discoverWorkspaces()
  const reverseDeps = new Map()
  for (const id of modules.keys()) reverseDeps.set(id, new Set())
  for (const [id, info] of modules.entries()) {
    for (const dep of info.directDeps) {
      if (!reverseDeps.has(dep)) reverseDeps.set(dep, new Set())
      reverseDeps.get(dep).add(id)
    }
  }

  const transitiveDependents = {}
  for (const id of modules.keys()) {
    const seen = new Set()
    const stack = [...(reverseDeps.get(id) ?? [])]
    while (stack.length > 0) {
      const cur = stack.pop()
      if (seen.has(cur)) continue
      seen.add(cur)
      for (const next of reverseDeps.get(cur) ?? []) {
        if (!seen.has(next)) stack.push(next)
      }
    }
    transitiveDependents[id] = [...seen].sort()
  }

  const sortedModules = {}
  for (const id of [...modules.keys()].sort()) {
    const info = modules.get(id)
    sortedModules[id] = {
      name: info.name,
      language: info.language,
      layer: info.layer,
      directDeps: info.directDeps,
      directDependents: [...(reverseDeps.get(id) ?? [])].sort(),
      transitiveDependents: transitiveDependents[id],
    }
  }

  return {
    schemaVersion: '1.0.0',
    moduleCount: Object.keys(sortedModules).length,
    modules: sortedModules,
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const checkOnly = process.argv.includes('--check')
  const graph = buildGraph()
  const serialized = `${JSON.stringify(graph, null, 2)}\n`
  if (checkOnly) {
    if (!existsSync(GRAPH_PATH)) {
      console.error('dependency graph missing; run node scripts/buildDependencyGraph.mjs')
      process.exit(1)
    }
    const existing = readFileSync(GRAPH_PATH, 'utf8')
    if (existing !== serialized) {
      console.error('verification/graph/dependencyGraph.json is out of date; run node scripts/buildDependencyGraph.mjs')
      process.exit(1)
    }
    console.log(`dependency graph verified (${graph.moduleCount} modules)`)
    process.exit(0)
  }
  mkdirSync(dirname(GRAPH_PATH), { recursive: true })
  writeFileSync(GRAPH_PATH, serialized, 'utf8')
  console.log(`wrote ${posix.normalize(relative(root, GRAPH_PATH))} (${graph.moduleCount} modules)`)
}
