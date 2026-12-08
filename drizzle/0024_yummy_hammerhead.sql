CREATE TABLE `appRecoveryTokens` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`tokenHash` varchar(64) NOT NULL,
	`tokenPrefix` varchar(24) NOT NULL,
	`label` varchar(160) NOT NULL,
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp,
	`usedAt` timestamp,
	`usedFrom` varchar(64),
	`revokedAt` timestamp,
	`revokedReason` varchar(255),
	CONSTRAINT `appRecoveryTokens_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_recovery_tokens_hash_unique` UNIQUE(`tokenHash`)
);
--> statement-breakpoint
CREATE INDEX `app_recovery_tokens_app_idx` ON `appRecoveryTokens` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `app_recovery_tokens_active_idx` ON `appRecoveryTokens` (`appId`,`usedAt`,`revokedAt`);