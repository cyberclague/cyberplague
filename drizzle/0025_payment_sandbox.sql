CREATE TABLE `paymentPlans` (
  `id` int AUTO_INCREMENT NOT NULL,
  `appId` int NOT NULL,
  `planId` varchar(64) NOT NULL,
  `durationDays` int NOT NULL,
  `amountMinor` int NOT NULL,
  `currency` varchar(3) NOT NULL DEFAULT 'BRL',
  `status` enum('active','archived') NOT NULL DEFAULT 'active',
  `version` int NOT NULL DEFAULT 1,
  `createdBy` varchar(120),
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  `updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT `paymentPlans_id` PRIMARY KEY(`id`),
  CONSTRAINT `payment_plans_app_plan_version_unique` UNIQUE(`appId`,`planId`,`version`)
);
--> statement-breakpoint
CREATE INDEX `payment_plans_app_status_idx` ON `paymentPlans` (`appId`,`status`);
--> statement-breakpoint

CREATE TABLE `paymentOrders` (
  `id` int AUTO_INCREMENT NOT NULL,
  `publicReference` varchar(64) NOT NULL,
  `appId` int NOT NULL,
  `provider` enum('mercadopago','stripe') NOT NULL,
  `providerCheckoutId` varchar(160),
  `providerPaymentId` varchar(160),
  `planId` varchar(64) NOT NULL,
  `durationDays` int NOT NULL,
  `customerReferenceHash` varchar(64),
  `amountMinor` int NOT NULL,
  `currency` varchar(3) NOT NULL DEFAULT 'BRL',
  `status` enum('pending','paid','fulfilled','failed','cancelled','refunded','chargeback') NOT NULL DEFAULT 'pending',
  `licenseId` int,
  `createdAt` timestamp NOT NULL DEFAULT (now()),
  `updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
  `paidAt` timestamp,
  `closedAt` timestamp,
  CONSTRAINT `paymentOrders_id` PRIMARY KEY(`id`),
  CONSTRAINT `payment_orders_public_ref_unique` UNIQUE(`publicReference`),
  CONSTRAINT `payment_orders_provider_checkout_unique` UNIQUE(`provider`,`providerCheckoutId`)
);
--> statement-breakpoint
CREATE INDEX `payment_orders_app_status_idx` ON `paymentOrders` (`appId`,`status`);
--> statement-breakpoint
CREATE INDEX `payment_orders_provider_payment_idx` ON `paymentOrders` (`provider`,`providerPaymentId`);
--> statement-breakpoint

CREATE TABLE `paymentEvents` (
  `id` int AUTO_INCREMENT NOT NULL,
  `provider` enum('mercadopago','stripe') NOT NULL,
  `providerEventId` varchar(160) NOT NULL,
  `providerPaymentId` varchar(160),
  `orderId` int,
  `eventType` varchar(80) NOT NULL,
  `status` varchar(24) NOT NULL,
  `payloadHash` varchar(64) NOT NULL,
  `processingStatus` enum('received','processed','ignored','failed') NOT NULL DEFAULT 'received',
  `errorCode` varchar(80),
  `metadataJson` json,
  `receivedAt` timestamp NOT NULL DEFAULT (now()),
  `processedAt` timestamp,
  CONSTRAINT `paymentEvents_id` PRIMARY KEY(`id`),
  CONSTRAINT `payment_events_provider_event_unique` UNIQUE(`provider`,`providerEventId`)
);
--> statement-breakpoint
CREATE INDEX `payment_events_order_idx` ON `paymentEvents` (`orderId`);
--> statement-breakpoint
CREATE INDEX `payment_events_status_idx` ON `paymentEvents` (`processingStatus`,`receivedAt`);
