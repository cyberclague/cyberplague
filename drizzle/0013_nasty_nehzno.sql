CREATE TABLE `appVersionBlocks` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`version` varchar(64) NOT NULL,
	`platform` varchar(32) NOT NULL DEFAULT 'android',
	`channel` varchar(32) NOT NULL DEFAULT 'stable',
	`status` enum('obsolete','blocked') NOT NULL DEFAULT 'obsolete',
	`active` boolean NOT NULL DEFAULT true,
	`blockEngine` boolean NOT NULL DEFAULT true,
	`title` varchar(160) NOT NULL DEFAULT 'Manutenção obrigatória',
	`message` varchar(255) NOT NULL DEFAULT 'Esta versão foi desativada. Atualize para continuar.',
	`buttonLabel` varchar(64) NOT NULL DEFAULT 'Abrir canal de atualizações',
	`updateUrl` varchar(1024),
	`splashImageUrl` varchar(1024),
	`reason` varchar(255),
	`createdBy` varchar(120),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `appVersionBlocks_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_version_blocks_unique` UNIQUE(`appId`,`version`,`platform`,`channel`)
);
--> statement-breakpoint
CREATE INDEX `app_version_blocks_app_active_idx` ON `appVersionBlocks` (`appId`,`active`);