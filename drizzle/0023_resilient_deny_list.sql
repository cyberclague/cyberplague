CREATE TABLE `securityOutbox` (
	`id` int AUTO_INCREMENT NOT NULL,
	`eventKey` varchar(160) NOT NULL,
	`eventType` enum('block','unblock') NOT NULL,
	`ip` varchar(64) NOT NULL,
	`payloadJson` json NOT NULL,
	`status` enum('pending','processing','done','failed') NOT NULL DEFAULT 'pending',
	`attempts` int NOT NULL DEFAULT 0,
	`availableAt` timestamp NOT NULL DEFAULT (now()),
	`lockedUntil` timestamp,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`processedAt` timestamp,
	CONSTRAINT `securityOutbox_id` PRIMARY KEY(`id`),
	CONSTRAINT `security_outbox_event_key_unique` UNIQUE(`eventKey`)
);
--> statement-breakpoint
ALTER TABLE `securityIpBlocks` ADD `version` int DEFAULT 1 NOT NULL;--> statement-breakpoint
CREATE INDEX `security_outbox_status_available_idx` ON `securityOutbox` (`status`,`availableAt`);--> statement-breakpoint
CREATE INDEX `security_outbox_ip_idx` ON `securityOutbox` (`ip`,`id`);--> statement-breakpoint
CREATE INDEX `security_ip_blocks_ip_status_expires_idx` ON `securityIpBlocks` (`ip`,`status`,`expiresAt`);