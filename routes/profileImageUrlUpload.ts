/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import { isIP } from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

class SSRFValidationError extends Error {
  constructor (message: string) {
    super(message)
    this.name = 'SSRFValidationError'
  }
}

function ipv6ToBytes (ip: string): number[] | null {
  const parts = ip.split(':')
  if (parts.length > 8) return null

  const doubleColonIndex = ip.indexOf('::')
  let expandedParts: string[]
  if (doubleColonIndex !== -1) {
    const left = ip.substring(0, doubleColonIndex).split(':').filter(Boolean)
    const right = ip.substring(doubleColonIndex + 2).split(':').filter(Boolean)
    const missingCount = 8 - (left.length + right.length)
    expandedParts = [...left, ...Array(missingCount).fill('0'), ...right]
  } else {
    expandedParts = parts
  }

  if (expandedParts.length !== 8) return null

  const bytes: number[] = []
  for (const part of expandedParts) {
    const val = parseInt(part, 16)
    if (isNaN(val) || val < 0 || val > 0xffff) return null
    bytes.push((val >> 8) & 0xff)
    bytes.push(val & 0xff)
  }
  return bytes
}

function isPrivateIp (ip: string): boolean {
  if (isIP(ip) === 4) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    // 127.0.0.0/8 (Loopback)
    if (parts[0] === 127) return true
    // 10.0.0.0/8 (Private)
    if (parts[0] === 10) return true
    // 172.16.0.0/12 (Private)
    if (parts[0] === 172 && (parts[1] >= 16 && parts[1] <= 31)) return true
    // 192.168.0.0/16 (Private)
    if (parts[0] === 192 && parts[1] === 168) return true
    // 169.254.0.0/16 (Link-local)
    if (parts[0] === 169 && parts[1] === 254) return true
    // 0.0.0.0/8 (Broadcast/any)
    if (parts[0] === 0) return true
    return false
  } else if (isIP(ip) === 6) {
    let normalized = ip.toLowerCase().trim()
    const bytes = ipv6ToBytes(normalized)
    if (bytes) {
      const isMapped = bytes.slice(0, 10).every(b => b === 0) && bytes[10] === 255 && bytes[11] === 255
      const isCompatible = bytes.slice(0, 12).every(b => b === 0)
      if (isMapped || isCompatible) {
        const ipv4Str = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`
        return isPrivateIp(ipv4Str)
      }
    }
    // Loopback: ::1
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true
    // Unspecified: ::
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true
    // Link-local: fe80::/10 (starts with fe8, fe9, fea, feb)
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true
    // Unique Local Address: fc00::/7 (starts with fc or fd)
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
    // Multicast: ff00::/8 (starts with ff)
    if (normalized.startsWith('ff')) return true
    return false
  }
  return true
}

async function validateUrl (urlString: string): Promise<void> {
  let parsedUrl: URL
  try {
    parsedUrl = new URL(urlString)
  } catch (error) {
    throw new SSRFValidationError('Invalid URL')
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new SSRFValidationError('Only HTTP and HTTPS protocols are allowed')
  }

  let hostname = parsedUrl.hostname
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    hostname = hostname.slice(1, -1)
  }

  const lowerHostname = hostname.toLowerCase()
  if (lowerHostname === 'localhost') {
    throw new SSRFValidationError('Access to private or local IP addresses is blocked')
  }

  if (isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) {
      throw new SSRFValidationError('Access to private or local IP addresses is blocked')
    }
  } else {
    try {
      const lookupResults = await dns.promises.lookup(hostname, { all: true })
      for (const result of lookupResults) {
        if (isPrivateIp(result.address)) {
          throw new SSRFValidationError('Access to private or local IP addresses is blocked')
        }
      }
    } catch (err) {
      throw new SSRFValidationError('Hostname resolution failed')
    }
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          await validateUrl(url)
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error: any) {
          if (error instanceof SSRFValidationError || error.name === 'SSRFValidationError') {
            next(error)
            return
          }
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
