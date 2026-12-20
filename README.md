# Attendance Analytics

Cross-platform Flutter app for an automated attendance system using face recognition workflows.

## Current Build Scope

This build implements the project up to the attendance analytics dashboard milestone:

- Cross-platform app shell for Android, iOS, macOS, Windows, and web
- Student, faculty, and admin access paths
- Real-time face attendance workflow screen
- GPS-based location verification UI
- Anti-spoofing verification flow UI
- Cloud database integration blueprint
- Attendance analytics dashboard

The remaining upgraded features are shown as later-development items inside the app so they can be added in the next phase.

## Stack Choice

- Client: Flutter
- Backend: Node.js with Express or NestJS
- AI service: Python FastAPI with OpenCV plus FaceNet or DeepFace
- Database: PostgreSQL for structured records, or Firebase for faster MVP sync
- Cloud: Firebase services or AWS
- Authentication: JWT with role-based access control

## Run

```powershell
..\flutter\bin\flutter.bat run -d windows
```

For web:

```powershell
..\flutter\bin\flutter.bat run -d chrome
```

## Backend configuration

Copy `.env.example` to `.env` and set `BIOMETRIC_ENCRYPTION_KEY` before starting the backend. Keep the key stable so encrypted face templates remain readable. Keep `.env` out of version control.
