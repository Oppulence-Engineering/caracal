// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Canonical Redis server-clock time and minute-bucket helpers shared across server apps.

export interface RedisTimeProvider {
  time?: () => Promise<readonly (string | number)[]>
}

export async function redisTimeMs(redis: RedisTimeProvider): Promise<number> {
  if (typeof redis.time !== 'function') return Date.now()
  const [seconds, microseconds] = await redis.time()
  const secondsPart = Number(seconds)
  const microsecondsPart = Number(microseconds)
  if (!Number.isFinite(secondsPart) || !Number.isFinite(microsecondsPart)) {
    throw new Error('redis TIME returned an invalid response')
  }
  return secondsPart * 1000 + Math.floor(microsecondsPart / 1000)
}

export async function redisMinuteBucket(redis: RedisTimeProvider): Promise<number> {
  return Math.floor((await redisTimeMs(redis)) / 60_000)
}
