import { type Request, type Response, type NextFunction } from 'express'

export function getLanguageList () {
  return async (_req: Request, res: Response, _next: NextFunction): Promise<void> => {
    res.status(200).json([{ key: 'en', lang: 'English', icons: ['gb', 'us'] }])
  }
}
