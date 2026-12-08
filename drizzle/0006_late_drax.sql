CREATE TABLE `appShield` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`enabled` boolean NOT NULL DEFAULT false,
	`sessionTtlSec` int NOT NULL DEFAULT 300,
	`challengeEnabled` boolean NOT NULL DEFAULT true,
	`challengeIntervalSec` int NOT NULL DEFAULT 120,
	`challengeTtlSec` int NOT NULL DEFAULT 20,
	`maxChallengeFailures` int NOT NULL DEFAULT 3,
	`blockOnDebugger` boolean NOT NULL DEFAULT true,
	`blockOnHook` boolean NOT NULL DEFAULT true,
	`blockOnEmulator` boolean NOT NULL DEFAULT false,
	`riskThreshold` int NOT NULL DEFAULT 60,
	`responseEncryption` boolean NOT NULL DEFAULT true,
	`keepaliveSec` int NOT NULL DEFAULT 45,
	`assetGrantRequired` boolean NOT NULL DEFAULT true,
	`grantTtlSec` int NOT NULL DEFAULT 120,
	`vmEnabled` boolean NOT NULL DEFAULT true,
	`halEnabled` boolean NOT NULL DEFAULT true,
	`behaviorSync` boolean NOT NULL DEFAULT true,
	`offProcessEnabled` boolean NOT NULL DEFAULT true,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appShield_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_shield_app_unique` UNIQUE(`appId`)
);
--> statement-breakpoint
CREATE TABLE `behaviorSamples` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`subject` varchar(64) NOT NULL,
	`deviceModel` varchar(120),
	`inputRate` double NOT NULL,
	`frameTimeMs` double NOT NULL,
	`jitterMs` double NOT NULL,
	`sampleJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `behaviorSamples_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `runtimeJobs` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`jobId` varchar(64) NOT NULL,
	`subject` varchar(64) NOT NULL,
	`type` enum('asset_verify','vm') NOT NULL,
	`status` enum('queued','running','completed','failed','expired') NOT NULL DEFAULT 'queued',
	`inputHash` varchar(64) NOT NULL,
	`inputJson` json,
	`resultJson` json,
	`error` varchar(255),
	`risk` int NOT NULL DEFAULT 0,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`startedAt` timestamp,
	`completedAt` timestamp,
	`expiresAt` timestamp NOT NULL,
	CONSTRAINT `runtimeJobs_id` PRIMARY KEY(`id`),
	CONSTRAINT `runtime_jobs_job_unique` UNIQUE(`jobId`)
);
--> statement-breakpoint
CREATE TABLE `runtimePrograms` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`key` varchar(80) NOT NULL,
	`name` varchar(160) NOT NULL,
	`description` varchar(255),
	`version` int NOT NULL DEFAULT 1,
	`bytecodeJson` json NOT NULL,
	`inputSchemaJson` json,
	`enabled` boolean NOT NULL DEFAULT true,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `runtimePrograms_id` PRIMARY KEY(`id`),
	CONSTRAINT `runtime_programs_app_key_unique` UNIQUE(`appId`,`key`)
);
--> statement-breakpoint
CREATE TABLE `shieldChallenges` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`sessionId` varchar(64) NOT NULL,
	`nonce` varchar(64) NOT NULL,
	`context` varchar(255) NOT NULL,
	`status` enum('pending','passed','failed') NOT NULL DEFAULT 'pending',
	`risk` int NOT NULL DEFAULT 0,
	`signalsJson` json,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp NOT NULL,
	`verifiedAt` timestamp,
	CONSTRAINT `shieldChallenges_id` PRIMARY KEY(`id`),
	CONSTRAINT `shield_challenges_nonce_unique` UNIQUE(`nonce`)
);
--> statement-breakpoint
CREATE TABLE `shieldSessions` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`sessionId` varchar(64) NOT NULL,
	`subject` varchar(64) NOT NULL,
	`hwidHash` varchar(64) NOT NULL,
	`keyEpoch` int NOT NULL,
	`status` enum('active','blocked','expired') NOT NULL DEFAULT 'active',
	`risk` int NOT NULL DEFAULT 0,
	`signalsJson` json,
	`lastSeenAt` timestamp NOT NULL DEFAULT (now()),
	`lastChallengeAt` timestamp,
	`challengeFailures` int NOT NULL DEFAULT 0,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp NOT NULL,
	CONSTRAINT `shieldSessions_id` PRIMARY KEY(`id`),
	CONSTRAINT `shield_sessions_session_unique` UNIQUE(`sessionId`)
);
--> statement-breakpoint
CREATE INDEX `behavior_samples_app_subject_idx` ON `behaviorSamples` (`appId`,`subject`);--> statement-breakpoint
CREATE INDEX `behavior_samples_app_created_idx` ON `behaviorSamples` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `runtime_jobs_app_subject_idx` ON `runtimeJobs` (`appId`,`subject`);--> statement-breakpoint
CREATE INDEX `runtime_jobs_app_status_idx` ON `runtimeJobs` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `runtime_programs_app_idx` ON `runtimePrograms` (`appId`);--> statement-breakpoint
CREATE INDEX `shield_challenges_app_session_idx` ON `shieldChallenges` (`appId`,`sessionId`);--> statement-breakpoint
CREATE INDEX `shield_sessions_app_subject_idx` ON `shieldSessions` (`appId`,`subject`);--> statement-breakpoint
CREATE INDEX `shield_sessions_app_status_idx` ON `shieldSessions` (`appId`,`status`);