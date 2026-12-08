ALTER TABLE `workspace` ADD `apiBaseUrl` varchar(512);--> statement-breakpoint
ALTER TABLE `workspace` ADD `jumpLinkTtlSeconds` int DEFAULT 30 NOT NULL;--> statement-breakpoint
ALTER TABLE `workspace` ADD `jumpLinkVersion` int DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE `workspace` ADD `jumpLinkUpdatedAt` timestamp;--> statement-breakpoint
ALTER TABLE `workspace` ADD `jumpLinkUpdatedBy` varchar(120);